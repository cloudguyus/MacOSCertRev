import AppKit
import SwiftUI

enum CertScribeInfo {
    static let appName = "CertScribe"
    static let copyright = "Copyright © 2026 cloudguyus"
    static let disclaimer = "CertScribe is provided for informational use only, as-is, without warranty of any kind."
    static let summary = "Native macOS X.509 certificate viewer and inspector. Upcoming work includes generating CSRs and creating self-signed or testing certificates."

    static var versionLine: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? ""
        let build = info?["CFBundleVersion"] as? String ?? ""
        if version.isEmpty { return "" }
        if build.isEmpty { return "Version \(version)" }
        return "Version \(version) (\(build))"
    }

    static func noticesText() -> String {
        let candidates = [
            Bundle.main.url(forResource: "THIRD_PARTY_NOTICES", withExtension: "md"),
            Bundle.main.url(forResource: "THIRD_PARTY_NOTICES", withExtension: "txt"),
        ]
        for url in candidates.compactMap({ $0 }) {
            if let text = try? String(contentsOf: url, encoding: .utf8), !text.isEmpty {
                return text
            }
        }
        return "Open source notices could not be loaded from the app bundle."
    }
}

struct AboutView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var showsNotices = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .center, spacing: 14) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .frame(width: 64, height: 64)
                VStack(alignment: .leading, spacing: 4) {
                    Text(CertScribeInfo.appName)
                        .font(.title.bold())
                    if !CertScribeInfo.versionLine.isEmpty {
                        Text(CertScribeInfo.versionLine)
                            .foregroundStyle(.secondary)
                    }
                    Text(CertScribeInfo.copyright)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }

            Text(CertScribeInfo.summary)
                .fixedSize(horizontal: false, vertical: true)

            Text(CertScribeInfo.disclaimer)
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            HStack {
                Button("Open Source Notices") {
                    showsNotices = true
                }
                Spacer()
                Button("OK") {
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(24)
        .frame(width: 460)
        .sheet(isPresented: $showsNotices) {
            NoticesView()
        }
    }
}

struct NoticesView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Open Source Notices")
                .font(.title2.bold())
            ScrollView {
                Text(CertScribeInfo.noticesText())
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack {
                Spacer()
                Button("Done") {
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(minWidth: 640, minHeight: 480)
    }
}
