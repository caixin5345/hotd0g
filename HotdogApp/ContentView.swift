import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @StateObject private var model = HotdogModel()
    @State private var manualInode = ""
    @State private var showPicker = false

    var body: some View {
        NavigationView {
            VStack(spacing: 16) {
                Text("hotd0g 沙箱逃逸 · Accounts 删除器")
                    .font(.headline)

                Text(model.status)
                    .multilineTextAlignment(.center)
                    .foregroundColor(.secondary)

                HStack {
                    Button("Seed blob（选择文件）") { showPicker = true }
                    Text(model.seeded ? "已就绪 ✓" : "未就绪")
                        .font(.footnote)
                        .foregroundColor(model.seeded ? .green : .orange)
                }

                TextField("手动 inode（可选，留空自动 fsgetpath）", text: $manualInode)
                    .textFieldStyle(RoundedBorderTextFieldStyle())
                    .keyboardType(.numberPad)

                Button {
                    model.runDelete(manualInode: manualInode)
                } label: {
                    Text("🗑 删除 /var/mobile/Library/Accounts")
                        .bold()
                        .foregroundColor(.white)
                        .padding()
                        .frame(maxWidth: .infinity)
                        .background(Color.red)
                        .cornerRadius(12)
                }

                ScrollView {
                    Text(model.log)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: .infinity)
                .background(Color(.secondarySystemBackground))
                .cornerRadius(8)
            }
            .padding()
            .navigationBarTitleDisplayMode(.inline)
            .sheet(isPresented: $showPicker) {
                DocumentPicker { url in model.seed(url: url) }
            }
        }
        .navigationViewStyle(StackNavigationViewStyle())
    }
}

final class HotdogModel: ObservableObject {
    @Published var status = "先 Seed blob，再点删除"
    @Published var log = ""
    @Published var seeded = HotdogCore.shared().hasSeededBlob()

    init() {
        HotdogCore.shared().logSink = { [weak self] line in
            self?.append(line)
        }
    }

    private func append(_ line: String) {
        log += line + "\n"
    }

    func seed(url: URL) {
        status = "处理种子书签…"
        HotdogCore.shared().seedBlob(with: url) { ok, msg in
            self.status = msg
            self.seeded = ok
        }
    }

    func runDelete(manualInode: String) {
        status = "运行中…"
        HotdogCore.shared().runDelete(withManualInode: manualInode) { ok, msg in
            self.status = msg
        }
    }
}

struct DocumentPicker: UIViewControllerRepresentable {
    var onPick: (URL) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [UTType.item], asCopy: true)
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(onPick: onPick) }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPick: (URL) -> Void
        init(onPick: @escaping (URL) -> Void) { self.onPick = onPick }

        func documentPicker(_ controller: UIDocumentPickerViewController,
                            didPickDocumentsAt urls: [URL]) {
            guard let url = urls.first else { return }
            onPick(url)
        }
    }
}
