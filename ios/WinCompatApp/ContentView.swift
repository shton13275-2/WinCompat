import SwiftUI
import UniformTypeIdentifiers

@MainActor
final class RuntimeController: ObservableObject {
    @Published var status = "EXEファイルを選択してね"
    @Published var selectedFileName: String?
    @Published var importedDLLNames: [String] = []
    @Published var hasRuntime = false
    @Published var canRun = false
    @Published var isCompleted = false

    private var runtime: OpaquePointer?

    deinit {
        if let runtime {
            wc_runtime_destroy(runtime)
        }
    }

    private func ensureRuntime() -> Bool {
        if runtime != nil {
            return true
        }

        var errorBuffer = [CChar](repeating: 0, count: 512)
        guard let newRuntime = errorBuffer.withUnsafeMutableBufferPointer({
            wc_runtime_create($0.baseAddress, $0.count)
        }) else {
            status = "ランタイム初期化エラー: " + String(cString: errorBuffer)
            return false
        }
        runtime = newRuntime
        hasRuntime = true
        return true
    }

    func addDependencies(urls: [URL]) {
        guard !urls.isEmpty else { return }
        guard urls.allSatisfy({ $0.pathExtension.lowercased() == "dll" }) else {
            status = "DLLファイル（.dll）を選択してね"
            return
        }
        guard selectedFileName == nil else {
            status = "DLLはEXEを読み込む前に追加してね"
            return
        }

        // Windows guest paths are case-insensitive and use the DLL filename
        // directly, so reject collisions before changing the runtime.
        let requestedNames = urls.map { $0.lastPathComponent.lowercased() }
        guard Set(requestedNames).count == requestedNames.count,
              Set(requestedNames).isDisjoint(with: importedDLLNames.map { $0.lowercased() }) else {
            status = "同じ名前のDLLは重複して登録できないよ"
            return
        }

        // Read every selected file first. A file-provider error must not leave
        // half of the selection registered in the guest filesystem.
        var dependencies: [(name: String, data: Data)] = []
        for url in urls {
            let didStartAccess = url.startAccessingSecurityScopedResource()
            defer {
                if didStartAccess {
                    url.stopAccessingSecurityScopedResource()
                }
            }

            do {
                let data = try Data(contentsOf: url)
                guard !data.isEmpty else {
                    status = "空のDLLは登録できないよ: " + url.lastPathComponent
                    return
                }
                dependencies.append((name: url.lastPathComponent, data: data))
            } catch {
                status = "DLL読み込みエラー (" + url.lastPathComponent + "): " +
                    error.localizedDescription
                return
            }
        }

        guard ensureRuntime(), let runtime else { return }

        for dependency in dependencies {
            let result = dependency.data.withUnsafeBytes { rawBuffer in
                ("C:/WinCompat/" + dependency.name).withCString { guestPath in
                    wc_runtime_add_file(
                        runtime,
                        rawBuffer.bindMemory(to: UInt8.self).baseAddress,
                        rawBuffer.count,
                        guestPath
                    )
                }
            }
            guard result == WC_RUNTIME_OK.rawValue else {
                let message = String(cString: wc_runtime_last_error(runtime))
                // The guest filesystem has no delete operation. Discard the
                // whole runtime so a retry cannot inherit a partial DLL set.
                wc_runtime_destroy(runtime)
                self.runtime = nil
                hasRuntime = false
                importedDLLNames = []
                status = "DLL追加エラー (" + dependency.name + "): " + message +
                    "。ランタイムを初期化したので、DLLを選び直してね"
                return
            }
            importedDLLNames.append(dependency.name)
        }

        status = "DLLを\(importedDLLNames.count)個登録したよ。続けてEXEを選択してね"
    }

    func load(url: URL) {
        if selectedFileName != nil {
            stop()
        }
        guard ensureRuntime(), let runtime else { return }

        let didStartAccess = url.startAccessingSecurityScopedResource()
        defer {
            if didStartAccess {
                url.stopAccessingSecurityScopedResource()
            }
        }

        do {
            let data = try Data(contentsOf: url)
            let loadResult = data.withUnsafeBytes { rawBuffer in
                ("C:/WinCompat/" + url.lastPathComponent).withCString { guestPath in
                    wc_runtime_load_executable(
                        runtime,
                        rawBuffer.bindMemory(to: UInt8.self).baseAddress,
                        rawBuffer.count,
                        guestPath
                    )
                }
            }

            guard loadResult == WC_RUNTIME_OK.rawValue else {
                let message = String(cString: wc_runtime_last_error(runtime))
                wc_runtime_destroy(runtime)
                self.runtime = nil
                hasRuntime = false
                importedDLLNames = []
                status = "EXE読み込みエラー: " + message
                return
            }

            selectedFileName = url.lastPathComponent
            canRun = true
            isCompleted = false
            status = "読み込み完了。実行ボタンで少しずつ動かせるよ"
        } catch {
            status = "ファイル読み込みエラー: " + error.localizedDescription
        }
    }

    func runOneQuantum() {
        guard let runtime, canRun else { return }
        var exitCode: UInt64 = 0
        let result = wc_runtime_run_quantum(runtime, 10_000, &exitCode)

        if result == WC_RUNTIME_YIELDED.rawValue {
            status = "実行中（次の実行単位を待ってる）"
        } else if result == WC_RUNTIME_COMPLETED.rawValue {
            canRun = false
            isCompleted = true
            status = "実行完了。終了コード: \(exitCode)"
        } else {
            status = "実行エラー: " + String(cString: wc_runtime_last_error(runtime))
            canRun = false
        }
    }

    func stop() {
        if let runtime {
            _ = wc_runtime_shutdown(runtime)
            wc_runtime_destroy(runtime)
            self.runtime = nil
        }
        hasRuntime = false
        canRun = false
        isCompleted = false
        selectedFileName = nil
        importedDLLNames = []
        status = "停止してランタイムを解放したよ"
    }
}

struct ContentView: View {
    @StateObject private var model = RuntimeController()
    @State private var showingFilePicker = false
    @State private var showingDLLPicker = false
    @State private var previewWindows: [GuestWindowSnapshot] = [
        GuestWindowSnapshot(
            title: "WinCompat GUI preview",
            width: 300,
            height: 190,
            drawCommands: [
                .fillRect(x: 18, y: 18, width: 264, height: 154,
                          red: 0.96, green: 0.97, blue: 0.99, alpha: 1),
                .strokeRect(x: 18, y: 18, width: 264, height: 154,
                            red: 0.28, green: 0.34, blue: 0.42, alpha: 1,
                            lineWidth: 1),
                .text("描画サーフェスは動作中", x: 32, y: 42, size: 14,
                      red: 0.12, green: 0.16, blue: 0.22, alpha: 1),
                .fillRect(x: 32, y: 78, width: 112, height: 30,
                          red: 0.16, green: 0.42, blue: 0.82, alpha: 1),
                .text("サンプルボタン", x: 42, y: 85, size: 12,
                      red: 1, green: 1, blue: 1, alpha: 1)
            ]
        )
    ]

    var body: some View {
        NavigationView {
            ScrollView {
            VStack(spacing: 18) {
                Image(systemName: "app.badge.checkmark")
                    .font(.system(size: 48))
                    .foregroundStyle(.blue)

                Text("WinCompat")
                    .font(.largeTitle.bold())

                Text("Windows PE32+ EXE の実行テスト")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                GroupBox("選択中のEXE") {
                    Text(model.selectedFileName ?? "未選択")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                GroupBox("登録済みDLL") {
                    if model.importedDLLNames.isEmpty {
                        Text("DLLはまだ登録されていないよ")
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    } else {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(model.importedDLLNames, id: \.self) { name in
                                Label(name, systemImage: "doc.badge.gearshape")
                                    .font(.footnote)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                GroupBox("GUI描画プレビュー") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("これはiOS側の描画確認用サンプル。実際のEXEの画面は、次の段階でランタイムと接続するよ。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        GuestWindowHost(windows: $previewWindows)
                            .frame(height: 260)
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                }

                GroupBox("実行状態") {
                    Text(model.status)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }

                Button {
                    showingDLLPicker = true
                } label: {
                    Label("依存DLLを追加", systemImage: "doc.badge.plus")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(model.selectedFileName != nil)

                Button {
                    showingFilePicker = true
                } label: {
                    Label("EXEを選択", systemImage: "doc")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)

                Button {
                    model.runOneQuantum()
                } label: {
                    Label("実行を進める", systemImage: "play.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(!model.canRun)

                Button(role: .destructive) {
                    model.stop()
                } label: {
                    Label("停止・解放", systemImage: "stop.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(!model.hasRuntime)

                Spacer()

                Text("現在は互換性テスト用。未対応APIや命令を使うEXEは動かない場合があるよ。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .padding()
            }
            .navigationBarTitleDisplayMode(.inline)
        }
        .fileImporter(
            isPresented: $showingDLLPicker,
            allowedContentTypes: [.item],
            allowsMultipleSelection: true
        ) { result in
            switch result {
            case .success(let urls):
                model.addDependencies(urls: urls)
            case .failure(let error):
                model.status = "DLL選択エラー: " + error.localizedDescription
            }
        }
        .fileImporter(
            isPresented: $showingFilePicker,
            allowedContentTypes: [.item],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                if let url = urls.first {
                    model.load(url: url)
                }
            case .failure(let error):
                model.status = "ファイル選択エラー: " + error.localizedDescription
            }
        }
    }
}
