import SwiftUI

struct ConnectionDetails: View {
  let report: Heartbeat

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 12) {
        row("Path", report.transport)
        row("Version", report.version ?? "Unavailable")
        if let network = report.network { identifier("Network", network) }
        if let device = report.device { identifier("Device", device) }
        Divider()
        if let expiry = report.configurationExpiry { deadline("Policy valid until", expiry) }
        if let expiry = report.sessionExpiry, expiry > 0 { deadline("Session ends", expiry) }
        if let expiry = report.certificateExpiry { deadline("Certificate expires", expiry) }
        if report.renewalDue == true {
          Label("Certificate renewal due", systemImage: "exclamationmark.triangle")
        }
        Divider()
        if let addresses = report.addresses, !addresses.isEmpty {
          Text("Assigned addresses").font(.headline)
          addressesView(addresses)
        }
        Text("Selected routes (\(report.routes ?? 0))").font(.headline)
        addressesView(report.prefixes ?? [])
      }.padding(.vertical, 14)
    }
    .frame(height: 406)
  }

  private func addressesView(_ values: [String]) -> some View {
    Text(values.joined(separator: "\n")).font(.system(size: 12, design: .monospaced))
      .foregroundStyle(.primary.opacity(0.74)).textSelection(.enabled)
  }

  private func row(_ label: String, _ value: String) -> some View {
    HStack(alignment: .firstTextBaseline) {
      Text(label)
      Spacer(minLength: 8)
      Text(value).fixedSize(horizontal: false, vertical: true)
        .foregroundStyle(.primary.opacity(0.74)).textSelection(.enabled)
        .multilineTextAlignment(.trailing)
    }
  }

  private func identifier(_ label: String, _ value: String) -> some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(label + " ID").font(.subheadline)
      Text(value).font(.system(size: 12, design: .monospaced))
        .textSelection(.enabled).foregroundStyle(.primary.opacity(0.74))
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  private func deadline(_ label: String, _ seconds: Int) -> some View {
    row(label, Date(timeIntervalSince1970: Double(seconds)).formatted(date: .abbreviated, time: .shortened))
  }
}

struct SupportSummary: View {
  let report: Heartbeat
  @ViewState private var copied: String?
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      hint("Review these details before sharing them. Laneway leaves out your addresses and device ID.")
      Text(report.supportSummary).font(.system(size: 12, design: .monospaced)).lineSpacing(4)
        .textSelection(.enabled).padding(12).frame(maxWidth: .infinity, alignment: .leading)
        .background(.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 9))
      Button {
        NSPasteboard.general.clearContents()
        if NSPasteboard.general.setString(report.supportSummary, forType: .string) {
          copied = report.supportSummary
        }
      } label: {
        Text(copied == report.supportSummary ? "Summary copied" : "Copy summary").frame(maxWidth: .infinity)
      }.buttonStyle(PrimaryButton())
    }.padding(.vertical, 14)
  }
}
