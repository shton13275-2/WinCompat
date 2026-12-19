import SwiftUI
import UIKit
import UniformTypeIdentifiers

private struct GuestKeyboardTextField: UIViewRepresentable {
    @Binding var text: String
    @Binding var isFirstResponder: Bool
    var onCommit: () -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    func makeUIView(context: Context) -> UITextField {
        let field = UITextField(frame: .zero)
        field.borderStyle = .none
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.spellCheckingType = .no
        field.returnKeyType = .send
        field.delegate = context.coordinator
        field.addTarget(context.coordinator, action: #selector(Coordinator.textChanged(_:)), for: .editingChanged)
        return field
    }

    func updateUIView(_ field: UITextField, context: Context) {
        context.coordinator.parent = self
        if field.text != text {
            field.text = text
        }
        if isFirstResponder && !field.isFirstResponder {
            DispatchQueue.main.async {
                field.becomeFirstResponder()
            }
        } else if !isFirstResponder && field.isFirstResponder {
            field.resignFirstResponder()
        }
    }

    final class Coordinator: NSObject, UITextFieldDelegate {
        var parent: GuestKeyboardTextField

        init(_ parent: GuestKeyboardTextField) {
            self.parent = parent
        }

        @objc func textChanged(_ sender: UITextField) {
            parent.text = sender.text ?? ""
        }

        func textFieldShouldReturn(_ textField: UITextField) -> Bool {
            parent.onCommit()
            return true
        }

        func textFieldDidBeginEditing(_ textField: UITextField) {
            if !parent.isFirstResponder {
                parent.isFirstResponder = true
            }
        }

        func textFieldDidEndEditing(_ textField: UITextField) {
            if parent.isFirstResponder {
                parent.isFirstResponder = false
            }
        }
    }
}

struct AppLibraryEntry: Identifiable, Codable, Equatable {
    let id: UUID
    let fileName: String
    let relativePath: String
    let addedAt: Date
    var launchCount: Int
    var lastLaunchedAt: Date?
}

private enum AppLibrarySortOrder: String, CaseIterable, Identifiable {
    case newest = "追加順"
    case name = "名前順"
    case mostUsed = "実行回数順"
    var id: String { rawValue }
}

@MainActor
final class RuntimeController: ObservableObject {
    private static let maximumGuestWindows = 16
    private static let maximumDrawCommandsPerWindow = 2048

    @Published var status = "EXEファイルを選択してね"
    @Published var selectedFileName: String?
    @Published var commandLineArguments = ""
    @Published var importedDLLNames: [String] = []
    @Published var hasRuntime = false
    @Published var canRun = false
    @Published var isExecuting = false
    @Published var isCompleted = false
    @Published var guestWindows: [GuestWindowSnapshot] = []
    @Published var guiCommandDiagnostics = "GUI commands: none received"
    @Published var guestInputDiagnostics = "Guest input: waiting"
    @Published var preflightReport = "EXE未選択"
    @Published var memoryStatsReport = "ランタイム未初期化"
    @Published private(set) var appLibraryEntries: [AppLibraryEntry] = []
    @Published var guestCursorStyle = 0
    @Published private(set) var logFileURL: URL?

    private var guiCommandTotals = [Int](repeating: 0, count: 13)

    private var runtime: OpaquePointer?
    private var executionTask: Task<Void, Never>?
    private var executionGeneration: UInt64 = 0
    private var keyboardTargetWindowID: UInt64?
    @Published private(set) var selectedAppID: UUID?

    init() {
        prepareLogFile()
        loadAppLibraryIndex()
        log("WinCompat session started")
    }

    private func prepareLogFile() {
        do {
            let documents = try FileManager.default.url(
                for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true
            )
            let directory = documents.appendingPathComponent("Logs", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
            formatter.dateFormat = "yyyyMMdd-HHmmss"
            let file = directory.appendingPathComponent("wincompat-\(formatter.string(from: Date())).log")
            guard FileManager.default.createFile(atPath: file.path, contents: Data()) else {
                throw CocoaError(.fileWriteUnknown)
            }
            logFileURL = file
        } catch {
            logFileURL = nil
        }
    }

    private func log(_ message: String) {
        guard let logFileURL else { return }
        let line = "[\(ISO8601DateFormatter().string(from: Date()))] \(message)\n"
        guard let data = line.data(using: .utf8),
              let handle = try? FileHandle(forWritingTo: logFileURL) else { return }
        defer { try? handle.close() }
        do {
            try handle.seekToEnd()
            try handle.write(contentsOf: data)
        } catch {
            // Logging must not interrupt guest execution.
        }
    }

    deinit {
        executionTask?.cancel()
        if let runtime {
            wc_runtime_destroy(runtime)
        }
    }

    private var appLibraryDirectory: URL {
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return documents.appendingPathComponent("Applications", isDirectory: true)
    }

    private func loadAppLibraryIndex() {
        guard let data = UserDefaults.standard.data(forKey: "WinCompat.AppLibrary.v1"),
              let entries = try? JSONDecoder().decode([AppLibraryEntry].self, from: data) else {
            appLibraryEntries = []
            return
        }
        appLibraryEntries = entries.filter {
            FileManager.default.fileExists(
                atPath: appLibraryDirectory.appendingPathComponent($0.relativePath).path
            )
        }
    }

    private func saveAppLibraryIndex() {
        guard let data = try? JSONEncoder().encode(appLibraryEntries) else { return }
        UserDefaults.standard.set(data, forKey: "WinCompat.AppLibrary.v1")
    }

    func importExecutable(url: URL) {
        guard url.pathExtension.lowercased() == "exe" else {
            status = "EXEファイル（.exe）を選択してね"
            return
        }
        let didStartAccess = url.startAccessingSecurityScopedResource()
        defer {
            if didStartAccess { url.stopAccessingSecurityScopedResource() }
        }
        do {
            let data = try Data(contentsOf: url)
            guard !data.isEmpty else {
                status = "空のEXEは追加できないよ"
                return
            }
            try FileManager.default.createDirectory(
                at: appLibraryDirectory, withIntermediateDirectories: true
            )
            let id = UUID()
            let storedName = id.uuidString + "-" + url.lastPathComponent
            let destination = appLibraryDirectory.appendingPathComponent(storedName)
            try data.write(to: destination, options: .atomic)
            let entry = AppLibraryEntry(
                id: id,
                fileName: url.lastPathComponent,
                relativePath: storedName,
                addedAt: Date(),
                launchCount: 0,
                lastLaunchedAt: nil
            )
            appLibraryEntries.append(entry)
            saveAppLibraryIndex()
            load(url: destination, appID: id)
        } catch {
            status = "EXEの保存に失敗したよ: " + error.localizedDescription
        }
    }

    func loadLibraryEntry(_ entry: AppLibraryEntry) {
        let url = appLibraryDirectory.appendingPathComponent(entry.relativePath)
        load(url: url, appID: entry.id)
    }

    private func ensureRuntime() -> Bool {
        if runtime != nil {
            return true
        }

        var errorBuffer = [CChar](repeating: 0, count: 16_384)
        guard let newRuntime = errorBuffer.withUnsafeMutableBufferPointer({
            wc_runtime_create($0.baseAddress, $0.count)
        }) else {
            status = "ランタイム初期化エラー: " + String(cString: errorBuffer)
            log("Runtime initialization failed: " + status)
            return false
        }
        runtime = newRuntime
        log("Runtime initialized")
        hasRuntime = true
        refreshMemoryStats()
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

    private func inspectExecutable(_ data: Data) -> String {
        func u16(_ offset: Int) -> UInt16? {
            guard offset >= 0, offset <= data.count - 2 else { return nil }
            return UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
        }
        func u32(_ offset: Int) -> UInt32? {
            guard offset >= 0, offset <= data.count - 4 else { return nil }
            return UInt32(data[offset]) |
                (UInt32(data[offset + 1]) << 8) |
                (UInt32(data[offset + 2]) << 16) |
                (UInt32(data[offset + 3]) << 24)
        }

        guard data.count >= 64, u16(0) == 0x5A4D,
              let peOffsetValue = u32(0x3C),
              peOffsetValue > 0 else {
            return "検査結果: MZヘッダーが見つからないか、ファイルが短すぎるよ"
        }
        let peOffset = Int(peOffsetValue)
        guard peOffset <= data.count - 24,
              u32(peOffset) == 0x00004550,
              let machine = u16(peOffset + 4),
              let sectionCount = u16(peOffset + 6),
              let optionalSize = u16(peOffset + 20),
              let optionalMagic = u16(peOffset + 24) else {
            return "検査結果: PEヘッダーが壊れているか、読み取れないよ"
        }

        let bitness: String
        switch optionalMagic {
        case 0x20B: bitness = "PE32+ / 64bit"
        case 0x10B: bitness = "PE32 / 32bit"
        default: bitness = "不明なOptional Header形式"
        }
        let machineName = machine == 0x8664 ? "x64" :
            (machine == 0x14C ? "x86" : String(format: "不明 (0x%04X)", machine))
        let optionalOffset = peOffset + 24
        let headerEnd = optionalOffset + Int(optionalSize)
        guard headerEnd >= optionalOffset, headerEnd <= data.count else {
            return "検査結果: Optional Headerのサイズが不正だよ"
        }
        guard optionalSize >= 70, let subsystemValue = u16(optionalOffset + 68) else {
            return "検査結果: Optional Headerが短すぎるよ"
        }
        let subsystem: String
        switch subsystemValue {
        case 2: subsystem = "Windows GUI"
        case 3: subsystem = "Windows CUI"
        case 1: subsystem = "Native"
        default: subsystem = "不明 (\(subsystemValue))"
        }

        guard sectionCount > 0, sectionCount <= 96 else {
            return "検査結果: セクション数が不正だよ (\(sectionCount))"
        }
        let sectionTableOffset = headerEnd
        let sectionTableBytes = Int(sectionCount) * 40
        guard sectionTableOffset <= data.count,
              sectionTableBytes <= data.count - sectionTableOffset else {
            return "検査結果: セクションテーブルがファイル範囲外だよ"
        }

        var sections: [(virtualAddress: UInt32, virtualSize: UInt32,
                        rawOffset: UInt32, rawSize: UInt32)] = []
        for index in 0..<Int(sectionCount) {
            let offset = sectionTableOffset + index * 40
            guard let virtualSize = u32(offset + 8),
                  let virtualAddress = u32(offset + 12),
                  let rawSize = u32(offset + 16),
                  let rawOffset = u32(offset + 20) else {
                return "検査結果: セクション情報を読み取れないよ"
            }
            if rawSize > 0 {
                guard UInt64(rawOffset) <= UInt64(data.count),
                      UInt64(rawSize) <= UInt64(data.count) - UInt64(rawOffset) else {
                    return "検査結果: セクション \(index + 1) のデータがファイル範囲外だよ"
                }
            }
            sections.append((virtualAddress, virtualSize, rawOffset, rawSize))
        }

        var lines = [
            "PE基本検査: ヘッダー正常",
            "形式: \(bitness)",
            "CPU: \(machineName)",
            "セクション数: \(sectionCount)",
            "サブシステム: \(subsystem)"
        ]
        if machine != 0x8664 || optionalMagic != 0x20B {
            lines.append("判定: 現在のx64実行対象とは形式が異なるよ")
            return lines.joined(separator: "\n")
        }

        lines.append("判定: WinCompatのx64対象形式")
        if optionalSize >= 128, u32(optionalOffset + 108).map({ $0 > 1 }) == true,
           let importRVA = u32(optionalOffset + 120),
           let importSize = u32(optionalOffset + 124),
           importRVA != 0, importSize >= 20 {
            func fileOffset(forRVA rva: UInt32) -> Int? {
                for section in sections {
                    let span = max(section.virtualSize, section.rawSize)
                    guard rva >= section.virtualAddress else { continue }
                    let delta = rva - section.virtualAddress
                    guard delta < span, delta < section.rawSize else { continue }
                    let absolute = UInt64(section.rawOffset) + UInt64(delta)
                    guard absolute <= UInt64(data.count - 1) else { continue }
                    return Int(absolute)
                }
                return nil
            }

            if let importOffset = fileOffset(forRVA: importRVA) {
                func u64(_ offset: Int) -> UInt64? {
                    guard offset >= 0, offset <= data.count - 8 else { return nil }
                    return UInt64(u32(offset) ?? 0) |
                        (UInt64(u32(offset + 4) ?? 0) << 32)
                }
                func readCString(at offset: Int, maximum: Int) -> String? {
                    guard offset >= 0, offset < data.count else { return nil }
                    var bytes: [UInt8] = []
                    for index in 0..<maximum {
                        let position = offset + index
                        guard position < data.count else { break }
                        let byte = data[position]
                        if byte == 0 { break }
                        bytes.append(byte)
                    }
                    guard !bytes.isEmpty else { return nil }
                    return String(bytes: bytes, encoding: .ascii)
                }

                var importedModules: [(name: String, symbols: [String])] = []
                var foundTerminator = false
                var totalSymbols = 0
                for descriptorIndex in 0..<64 {
                    let descriptor = importOffset + descriptorIndex * 20
                    guard descriptor <= data.count - 20,
                          let originalThunk = u32(descriptor),
                          let nameRVA = u32(descriptor + 12),
                          let firstThunk = u32(descriptor + 16) else { break }
                    if originalThunk == 0 && nameRVA == 0 && firstThunk == 0 {
                        foundTerminator = true
                        break
                    }
                    guard let nameOffset = fileOffset(forRVA: nameRVA),
                          let moduleName = readCString(at: nameOffset, maximum: 260) else {
                        continue
                    }

                    var symbols: [String] = []
                    let thunkRVA = originalThunk != 0 ? originalThunk : firstThunk
                    if let thunkOffset = fileOffset(forRVA: thunkRVA) {
                        for thunkIndex in 0..<512 {
                            let entryOffset = thunkOffset + thunkIndex * 8
                            guard let thunk = u64(entryOffset), thunk != 0 else { break }
                            let ordinalFlag: UInt64 = 0x8000000000000000
                            if (thunk & ordinalFlag) != 0 {
                                symbols.append("ordinal #\(thunk & 0xFFFF)")
                            } else if thunk <= UInt64(UInt32.max),
                                      let symbolOffset = fileOffset(forRVA: UInt32(thunk)),
                                      let symbolName = readCString(at: symbolOffset + 2, maximum: 256) {
                                symbols.append(symbolName)
                            } else {
                                symbols.append("(関数名を読み取れない)")
                            }
                            totalSymbols += 1
                            if totalSymbols >= 256 { break }
                        }
                    }
                    importedModules.append((moduleName, symbols))
                    if totalSymbols >= 256 { break }
                }

                if !importedModules.isEmpty {
                    lines.append("インポートDLL: \(importedModules.map(\.name).joined(separator: ", "))")
                    lines.append("インポート関数:")
                    for module in importedModules {
                        let preview = module.symbols.prefix(12)
                        if preview.isEmpty {
                            lines.append("  \(module.name): 関数一覧を読み取れない")
                        } else {
                            lines.append("  \(module.name): \(preview.joined(separator: ", "))" +
                                (module.symbols.count > preview.count ? " ほか\(module.symbols.count - preview.count)件" : ""))
                        }
                    }
                    if totalSymbols >= 256 {
                        lines.append("  ※安全のため256件で表示を打ち切ったよ")
                    }
                } else if foundTerminator {
                    lines.append("インポートDLL: なし")
                } else {
                    lines.append("インポートDLL: 読み取り不能（実行互換性は未判定）")
                }
            } else {
                lines.append("インポートDLL: RVAをファイル位置に変換できないよ")
            }
        } else {
            lines.append("インポートDLL: なし、またはディレクトリ情報なし")
        }
        lines.append("注意: 関数名は表示のみ。API実装の有無・CPU命令の対応は実行時に確認")
        return lines.joined(separator: "\n")
    }

    private func load(url: URL, appID: UUID? = nil) {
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
            preflightReport = inspectExecutable(data)
            let loadResult = data.withUnsafeBytes { rawBuffer in
                ("C:/WinCompat/" + url.lastPathComponent).withCString { guestPath in
                    commandLineArguments.withCString { commandLine in
                        wc_runtime_load_executable_with_arguments(
                            runtime,
                            rawBuffer.bindMemory(to: UInt8.self).baseAddress,
                            rawBuffer.count,
                            guestPath,
                            commandLine
                        )
                    }
                }
            }

            guard loadResult == WC_RUNTIME_OK.rawValue else {
                let message = String(cString: wc_runtime_last_error(runtime))
                let diagnosis: String
                if message.contains("Unresolved imports:") {
                    diagnosis = "起動判定: インポート関数が未解決"
                } else if message.contains("Could not locate PE32+ dependency:") ||
                            message.contains("Could not locate PE32+ dependencies:") ||
                            message.contains("Could not locate forwarded-export target DLL:") {
                    diagnosis = "起動判定: 必要なDLLが見つからない"
                } else {
                    diagnosis = "起動判定: ロード失敗（原因を確認してね）"
                }
                preflightReport += "\n\n" + diagnosis + "\n詳細: " + message
                wc_runtime_destroy(runtime)
                self.runtime = nil
                hasRuntime = false
                importedDLLNames = []
                status = "EXE読み込みエラー: " + message
                log("EXE load failed: " + message)
                return
            }

            preflightReport += "\n\n起動判定: PEロード成功・インポート解決済み"
            selectedFileName = appID.flatMap { id in appLibraryEntries.first(where: { $0.id == id })?.fileName } ?? url.lastPathComponent
            selectedAppID = appID
            log("Loaded EXE: \(url.lastPathComponent), bytes=\(data.count)")
            canRun = true
            isCompleted = false
            status = "読み込み完了。「実行開始」でウィンドウを表示できるよ"
            refreshMemoryStats()
        } catch {
            status = "ファイル読み込みエラー: " + error.localizedDescription
        }
    }

    private func pollGUICommands() {
        guard let runtime else { return }

        var receivedCommands = 0
        for _ in 0..<256 {
            var command = wc_gui_command()
            let result = wc_runtime_poll_gui_command(runtime, &command)
            if result <= 0 { break }
            receivedCommands += 1
            let commandIndex = Int(command.type)
            if guiCommandTotals.indices.contains(commandIndex) {
                guiCommandTotals[commandIndex] += 1
            }

            let text = withUnsafeBytes(of: command.text) { bytes -> String in
                guard let baseAddress = bytes.baseAddress else { return "" }
                return String(cString: baseAddress.assumingMemoryBound(to: CChar.self))
            }

            switch command.type {
            case 1: // createWindow
                guestWindows.removeAll { $0.id == command.window_id }
                guard guestWindows.count < Self.maximumGuestWindows else {
                    status = "表示できるウィンドウ数の上限（16個）に達したよ"
                    continue
                }
                let cascade = CGFloat(12 + (guestWindows.count % 8) * 22)
                guestWindows.append(
                    GuestWindowSnapshot(
                        id: command.window_id,
                        title: text,
                        width: CGFloat(command.width),
                        height: CGFloat(command.height),
                        offsetX: command.x == Int32.min ? cascade : CGFloat(command.x),
                        offsetY: command.y == Int32.min ? cascade : CGFloat(command.y)
                    )
                )
                if keyboardTargetWindowID == nil {
                    keyboardTargetWindowID = command.window_id
                }
            case 2: // showWindow
                if let index = guestWindows.firstIndex(where: { $0.id == command.window_id }) {
                    guestWindows[index].isVisible = true
                    if keyboardTargetWindowID == nil {
                        keyboardTargetWindowID = command.window_id
                    }
                } else {
                    for index in guestWindows.indices {
                        if let controlIndex = guestWindows[index].editControls.firstIndex(
                            where: { $0.id == command.window_id }
                        ) {
                            guestWindows[index].editControls[controlIndex].isVisible = true
                        }
                    }
                }
            case 3: // destroyWindow
                if guestWindows.contains(where: { $0.id == command.window_id }) {
                    guestWindows.removeAll { $0.id == command.window_id }
                } else {
                    for index in guestWindows.indices {
                        guestWindows[index].editControls.removeAll {
                            $0.id == command.window_id
                        }
                    }
                }
                if keyboardTargetWindowID == command.window_id {
                    keyboardTargetWindowID = guestWindows.last(where: { $0.isVisible })?.id
                }
            case 4: // setWindowTitle
                log("GUI window title update: window=\(command.window_id), text=\(text)")
                if let index = guestWindows.firstIndex(where: { $0.id == command.window_id }) {
                    guestWindows[index].title = text
                }
            case 5: // drawText
                appendDrawCommand(
                    .text(
                        text,
                        x: CGFloat(command.x), y: CGFloat(command.y),
                        red: Double(command.red) / 255,
                        green: Double(command.green) / 255,
                        blue: Double(command.blue) / 255,
                        alpha: Double(command.alpha) / 255
                    ),
                    to: command.window_id
                )
            case 6: // fillRect
                appendDrawCommand(
                    .fillRect(
                        x: CGFloat(command.x), y: CGFloat(command.y),
                        width: CGFloat(command.width), height: CGFloat(command.height),
                        red: Double(command.red) / 255,
                        green: Double(command.green) / 255,
                        blue: Double(command.blue) / 255,
                        alpha: Double(command.alpha) / 255
                    ),
                    to: command.window_id
                )
            case 7: // strokeRect
                appendDrawCommand(
                    .strokeRect(
                        x: CGFloat(command.x), y: CGFloat(command.y),
                        width: CGFloat(command.width), height: CGFloat(command.height),
                        red: Double(command.red) / 255,
                        green: Double(command.green) / 255,
                        blue: Double(command.blue) / 255,
                        alpha: Double(command.alpha) / 255,
                        lineWidth: CGFloat(max(1, command.line_width))
                    ),
                    to: command.window_id
                )
            case 8: // hideWindow
                if let index = guestWindows.firstIndex(where: { $0.id == command.window_id }) {
                    guestWindows[index].isVisible = false
                    if keyboardTargetWindowID == command.window_id {
                        keyboardTargetWindowID = guestWindows.last(where: { $0.isVisible })?.id
                    }
                } else {
                    for index in guestWindows.indices {
                        if let controlIndex = guestWindows[index].editControls.firstIndex(
                            where: { $0.id == command.window_id }
                        ) {
                            guestWindows[index].editControls[controlIndex].isVisible = false
                            if keyboardTargetWindowID == command.window_id {
                                keyboardTargetWindowID = guestWindows[index].id
                            }
                        }
                    }
                }
            case 9: // clearWindow, sent at BeginPaint before the new frame
                if let index = guestWindows.firstIndex(where: { $0.id == command.window_id }) {
                    guestWindows[index].drawCommands.removeAll(keepingCapacity: true)
                }
            case 10: // setCursor; x is 0 for arrow and 1 for hand
                guestCursorStyle = command.x == 1 ? 1 : 0
            case 11: // createEditControl
                guard let parentIndex = guestWindows.firstIndex(
                    where: { $0.id == command.parent_window_id }
                ) else { continue }
                guard guestWindows[parentIndex].editControls.count < 64 else {
                    status = "入力欄の表示数の上限（64個）に達したよ"
                    continue
                }
                guestWindows[parentIndex].editControls.removeAll {
                    $0.id == command.window_id
                }
                guestWindows[parentIndex].editControls.append(
                    GuestEditControlSnapshot(
                        id: command.window_id,
                        x: CGFloat(command.x),
                        y: CGFloat(command.y),
                        width: CGFloat(max(1, command.width)),
                        height: CGFloat(max(1, command.height)),
                        text: text,
                        isVisible: (command.style & 0x10000000) != 0,
                        isEditable: (command.style & 0x00000800) == 0
                    )
                )
            case 12: // updateEditControl
                for index in guestWindows.indices {
                    if let controlIndex = guestWindows[index].editControls.firstIndex(
                        where: { $0.id == command.window_id }
                    ) {
                        guestWindows[index].editControls[controlIndex].text = text
                    }
                }
            default:
                status = "未対応のGUIコマンドを受信したよ: \(command.type)"
            }
        }
        if receivedCommands > 0 {
            log("GUI commands received: count=\(receivedCommands), totals=\(guiCommandTotals)")
            guiCommandDiagnostics = "GUI cmd total=\(guiCommandTotals.reduce(0, +)) create=\(guiCommandTotals[1]) show=\(guiCommandTotals[2]) text=\(guiCommandTotals[5]) fill=\(guiCommandTotals[6]) stroke=\(guiCommandTotals[7]) clear=\(guiCommandTotals[9]) edit=\(guiCommandTotals[11])/\(guiCommandTotals[12])"
        }
    }

    private func appendDrawCommand(_ drawCommand: GuestDrawCommand, to windowID: UInt64) {
        guard let index = guestWindows.firstIndex(where: { $0.id == windowID }),
              guestWindows[index].drawCommands.count < Self.maximumDrawCommandsPerWindow else {
            return
        }
        guestWindows[index].drawCommands.append(drawCommand)
    }

    func bringGuestWindowToFront(_ windowID: UInt64) {
        guard let index = guestWindows.firstIndex(where: { $0.id == windowID }),
              guestWindows[index].isVisible else { return }
        let window = guestWindows.remove(at: index)
        guestWindows.append(window)
        keyboardTargetWindowID = windowID
        log("Guest window focused: id=\(windowID), title=\(window.title)")
    }

    func postGUIInput(type: UInt32, windowID: UInt64, x: Int32, y: Int32) {
        guard let runtime else { return }
        var input = wc_gui_input()
        input.type = type
        input.window_id = windowID
        input.x = x
        input.y = y
        if wc_runtime_post_gui_input(runtime, &input) != WC_RUNTIME_OK.rawValue {
            status = "GUI入力をランタイムに送れなかったよ"
            log("GUI input failed: type=\(type), window=\(windowID)")
        } else {
            if type == 4 || type == 5 || type == 6 {
                log("GUI input queued: type=\(type), window=\(windowID), x=\(x), y=\(y)")
            }
            if type == 4 { // left click selects the guest keyboard target
                keyboardTargetWindowID = windowID
            }
        }
    }

    func noteGuestManualInputFallback() {
        guestInputDiagnostics = "manual keyboard fallback: parent window receives WM_CHAR"
        log("Guest input: manual keyboard fallback enabled")
    }

    func recordGuestInputFocusRequest(windowID: UInt64, requested: Bool) {
        let matchingControls = guestWindows.flatMap { window in
            window.editControls
                .filter { $0.id == windowID }
                .map { control in
                    "parent=\(window.id), visible=\(window.isVisible && control.isVisible), editable=\(control.isEditable)"
                }
        }
        let matchText = matchingControls.isEmpty ? "no matching EDIT control" : matchingControls.joined(separator: "; ")
        guestInputDiagnostics = "tap target=\(windowID), focusRequested=\(requested), \(matchText)"
        log("Guest input focus: " + guestInputDiagnostics)
    }

    func resolveGuestTextInputTarget(
        parentWindowID: UInt64, x: Int32, y: Int32
    ) -> (windowID: UInt64, x: Int32, y: Int32)? {
        guard let window = guestWindows.first(where: { $0.id == parentWindowID && $0.isVisible }) else {
            return nil
        }
        guard let control = window.editControls.reversed().first(where: { control in
            control.isVisible && control.isEditable &&
                CGFloat(x) >= control.x && CGFloat(y) >= control.y &&
                CGFloat(x) < control.x + control.width &&
                CGFloat(y) < control.y + control.height
        }) else {
            return nil
        }
        return (
            windowID: control.id,
            x: x - Int32(control.x),
            y: y - Int32(control.y)
        )
    }

    func isTextInputControl(_ windowID: UInt64) -> Bool {
        guestWindows.contains { window in
            window.isVisible && window.editControls.contains { control in
                control.id == windowID && control.isVisible && control.isEditable
            }
        }
    }

    // Some GUI programs draw their own input boxes instead of creating a
    // native Win32 EDIT child. In that case, use the parent window as the
    // text target and let the iOS text field act as its keyboard proxy.
    func usesManualTextInputFallback(_ windowID: UInt64) -> Bool {
        guestWindows.contains { window in
            window.id == windowID && window.isVisible && window.editControls.isEmpty
        }
    }

    private func isVisibleTextTarget(_ windowID: UInt64) -> Bool {
        guestWindows.contains { window in
            if window.id == windowID { return window.isVisible }
            return window.isVisible && window.editControls.contains { control in
                control.id == windowID && control.isVisible && control.isEditable
            }
        }
    }

    @discardableResult
    func sendTextToGuest(_ text: String, includeEnter: Bool = false) -> Bool {
        guard let windowID = keyboardTargetWindowID,
              isVisibleTextTarget(windowID) else {
            status = "先に入力したいウィンドウをタップしてね"
            return false
        }
        let allCodeUnits = Array(text.utf16)
        var codeUnits = Array(allCodeUnits.prefix(127))
        if let last = codeUnits.last, (0xd800...0xdbff).contains(last) {
            codeUnits.removeLast()
        }
        guard !codeUnits.isEmpty || includeEnter else { return false }

        for codeUnit in codeUnits {
            guard postGuestCharacter(codeUnit, windowID: windowID) else { return false }
        }
        if includeEnter,
           !postGuestCharacter(0x000d, windowID: windowID) {
            return false
        }
        status = allCodeUnits.count > codeUnits.count
            ? "文字を送信したよ（長文は一部省略）"
            : (includeEnter ? "文字とEnterを送信したよ" : "文字を送信したよ")
        return true
    }

    private func postGuestCharacter(_ codeUnit: UInt16, windowID: UInt64) -> Bool {
        guard let runtime else { return false }
        var input = wc_gui_input()
        input.type = 7 // WC_GUI_INPUT_CHARACTER
        input.window_id = windowID
        input.x = Int32(codeUnit)
        input.y = 0
        guard wc_runtime_post_gui_input(runtime, &input) == WC_RUNTIME_OK.rawValue else {
            status = "文字入力をランタイムに送れなかったよ"
            return false
        }
        return true
    }

    func refreshMemoryStats() {
        guard let runtime else {
            memoryStatsReport = "ランタイム未初期化"
            return
        }
        var stats = wc_memory_stats()
        guard wc_runtime_get_memory_stats(runtime, &stats) == WC_RUNTIME_OK.rawValue else {
            memoryStatsReport = "メモリ情報を取得できないよ"
            return
        }
        let capacity = ByteCountFormatter.string(fromByteCount: Int64(stats.capacity_bytes), countStyle: .memory)
        let mapped = ByteCountFormatter.string(fromByteCount: Int64(stats.mapped_bytes), countStyle: .memory)
        let free = ByteCountFormatter.string(fromByteCount: Int64(stats.free_bytes), countStyle: .memory)
        memoryStatsReport = """
        ゲストアドレス空間
        割り当て済み: \(mapped)
        空き容量: \(free)
        上限: \(capacity)
        メモリ領域数: \(stats.region_count)
        """
    }

    func runOneQuantum() {
        guard let runtime, canRun else { return }
        let clockResult = wc_runtime_advance_virtual_time(runtime, 16)
        guard clockResult == WC_RUNTIME_OK.rawValue else {
            let message = String(cString: wc_runtime_last_error(runtime))
            status = "仮想時間を進められなかったよ: " + message
            preflightReport += "\n\n実行時診断: 仮想時間の更新に失敗\n詳細: " + message
            log("Execution failed: " + status)
            canRun = false
            return
        }
        var exitCode: UInt64 = 0
        let result = wc_runtime_run_quantum(runtime, 10_000, &exitCode)
        pollGUICommands()
        refreshMemoryStats()

        if result == WC_RUNTIME_YIELDED.rawValue {
            status = "実行中（次の実行単位を待ってる）"
        } else if result == WC_RUNTIME_COMPLETED.rawValue {
            canRun = false
            isCompleted = true
            status = "実行完了。終了コード: \(exitCode)"
            log("Execution completed: exitCode=\(exitCode)")
        } else {
            let message = String(cString: wc_runtime_last_error(runtime))
            let diagnosis = message.contains("Unsupported x64 opcode")
                ? "実行時診断: 未対応のx64命令"
                : "実行時診断: ランタイム実行エラー"
            status = "実行エラー: " + message
            preflightReport += "\n\n" + diagnosis + "\n詳細: " + message
            log("Execution failed: " + status)
            canRun = false
        }
    }

    func toggleExecution() {
        if isExecuting {
            pauseExecution()
            status = "実行を一時停止したよ"
            return
        }
        guard canRun else { return }
        if let selectedAppID,
           let index = appLibraryEntries.firstIndex(where: { $0.id == selectedAppID }) {
            appLibraryEntries[index].launchCount += 1
            appLibraryEntries[index].lastLaunchedAt = Date()
            saveAppLibraryIndex()
        }

        executionGeneration &+= 1
        let generation = executionGeneration
        isExecuting = true
        status = "実行中…"
        executionTask = Task { [weak self] in
            while !Task.isCancelled,
                  self?.runPumpQuantum(for: generation) == true {
                do {
                    try await Task.sleep(nanoseconds: 16_000_000)
                } catch {
                    break
                }
            }
            self?.finishExecutionPump(for: generation)
        }
    }

    private func runPumpQuantum(for generation: UInt64) -> Bool {
        guard executionGeneration == generation, canRun else { return false }
        runOneQuantum()
        return executionGeneration == generation && canRun
    }

    private func finishExecutionPump(for generation: UInt64) {
        guard executionGeneration == generation else { return }
        executionTask = nil
        isExecuting = false
    }

    func pauseExecution() {
        executionGeneration &+= 1
        executionTask?.cancel()
        executionTask = nil
        isExecuting = false
    }

    func restartExecution() {
        guard let selectedAppID,
              let entry = appLibraryEntries.first(where: { $0.id == selectedAppID }) else {
            status = "再起動するアプリをアプリ一覧から読み込んでね"
            return
        }

        stop()
        loadLibraryEntry(entry)
        guard canRun else { return }
        toggleExecution()
        status = "アプリを再起動したよ"
        log("Application restarted: \(entry.fileName)")
    }

    func stop() {
        pauseExecution()
        if let runtime {
            _ = wc_runtime_shutdown(runtime)
            wc_runtime_destroy(runtime)
            self.runtime = nil
        }
        hasRuntime = false
        canRun = false
        isCompleted = false
        selectedFileName = nil
        selectedAppID = nil
        memoryStatsReport = "ランタイム未初期化"
        importedDLLNames = []
        guestWindows = []
        keyboardTargetWindowID = nil
        status = "停止してランタイムを解放したよ"
        log("Runtime stopped and released")
    }
}

struct ContentView: View {
    @StateObject private var model = RuntimeController()
    @State private var selectedTab = 0
    @State private var showingFilePicker = false
    @State private var showingDLLPicker = false
    @State private var showingGuestDisplay = false
    @State private var showingRuntimeDetails = false
    @State private var guestTextInput = ""
    @State private var appSearchText = ""
    @State private var appSortOrder: AppLibrarySortOrder = .newest
    @State private var guestTextInputFocused = false

    private let columns = [
        GridItem(.flexible(), spacing: 14),
        GridItem(.flexible(), spacing: 14)
    ]

    private var filteredAppEntries: [AppLibraryEntry] {
        let filtered = model.appLibraryEntries.filter {
            appSearchText.isEmpty ||
                $0.fileName.localizedCaseInsensitiveContains(appSearchText)
        }
        switch appSortOrder {
        case .newest:
            return filtered.sorted { $0.addedAt > $1.addedAt }
        case .name:
            return filtered.sorted {
                $0.fileName.localizedCaseInsensitiveCompare($1.fileName) == .orderedAscending
            }
        case .mostUsed:
            return filtered.sorted {
                if $0.launchCount == $1.launchCount { return $0.addedAt > $1.addedAt }
                return $0.launchCount > $1.launchCount
            }
        }
    }

    var body: some View {
        TabView(selection: $selectedTab) {
            appLibrary
                .tabItem { Label("アプリ", systemImage: "square.grid.2x2.fill") }
                .tag(0)

            fileLibrary
                .tabItem { Label("ファイル", systemImage: "folder.fill") }
                .tag(1)

            diagnostics
                .tabItem { Label("診断", systemImage: "waveform.path.ecg") }
                .tag(2)

            settings
                .tabItem { Label("設定", systemImage: "gearshape.fill") }
                .tag(3)
        }
        .tint(.blue)
        .fullScreenCover(isPresented: $showingGuestDisplay) {
            NavigationStack {
                VStack(spacing: 0) {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(model.selectedFileName ?? "Windowsアプリ")
                                .font(.headline)
                                .lineLimit(1)
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(model.isExecuting ? Color.green : Color.secondary)
                                    .frame(width: 7, height: 7)
                                Text(model.isExecuting ? "実行中" : (model.canRun ? "一時停止中" : model.status))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                        Spacer(minLength: 8)
                        if !model.guestWindows.filter({ $0.isVisible }).isEmpty {
                            Menu {
                                ForEach(model.guestWindows.filter { $0.isVisible }) { window in
                                    Button {
                                        model.bringGuestWindowToFront(window.id)
                                    } label: {
                                        Label(window.title.isEmpty ? "ウィンドウ \(window.id)" : window.title,
                                              systemImage: "macwindow")
                                    }
                                }
                            } label: {
                                Label("\(model.guestWindows.filter { $0.isVisible }.count) ウィンドウ",
                                      systemImage: "macwindow")
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 7)
                                    .background(.thinMaterial, in: Capsule())
                            }
                            .accessibilityLabel("表示するウィンドウを切り替え")
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)

                    GuestWindowHost(windows: $model.guestWindows, guestCursorStyle: model.guestCursorStyle) { type, id, x, y in
                        // Keep GuestWindowHost's tap/cursor behavior untouched.
                        // Resolve a child EDIT target here when the host reports
                        // the parent window plus client coordinates.
                        let resolvedEditTarget = type == 4
                            ? model.resolveGuestTextInputTarget(
                                parentWindowID: id, x: x, y: y
                            )
                            : nil
                        let inputWindowID = resolvedEditTarget?.windowID ?? id
                        let inputX = resolvedEditTarget?.x ?? x
                        let inputY = resolvedEditTarget?.y ?? y
                        let usesManualInput = type == 4 &&
                            resolvedEditTarget == nil &&
                            model.usesManualTextInputFallback(id)
                        let shouldFocusGuestTextInput =
                            type == 4 && (
                                resolvedEditTarget != nil ||
                                model.isTextInputControl(id) ||
                                usesManualInput
                            )
                        model.recordGuestInputFocusRequest(
                            windowID: inputWindowID, requested: shouldFocusGuestTextInput
                        )
                        if usesManualInput {
                            model.noteGuestManualInputFallback()
                        }
                        model.postGUIInput(
                            type: type, windowID: inputWindowID, x: inputX, y: inputY
                        )

                        // UIKit gesture callbacks can arrive during SwiftUI's
                        // update cycle. Apply FocusState on the next main-loop
                        // turn so the native iOS keyboard is reliably presented.
                        DispatchQueue.main.async {
                            guestTextInputFocused = shouldFocusGuestTextInput
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Color(uiColor: .secondarySystemBackground))
                    .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                    .padding(.horizontal, 10)
                    .padding(.bottom, 10)

                    DisclosureGroup("実行ログ・状態", isExpanded: $showingRuntimeDetails) {
                        VStack(alignment: .leading, spacing: 5) {
                            Text(model.status)
                            Text(model.guiCommandDiagnostics)
                                .font(.system(size: 10, design: .monospaced))
                            Text(model.guestInputDiagnostics)
                                .font(.system(size: 10, design: .monospaced))
                            Text("タップでクリック、1本指ドラッグでマウス移動、2本指操作でスクロール")
                                .font(.caption2)
                        }
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.top, 8)
                    }
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 16)
                    .padding(.bottom, 10)

                    VStack(spacing: 10) {
                        HStack(spacing: 10) {
                            Button {
                                model.toggleExecution()
                            } label: {
                                Label(model.isExecuting ? "一時停止" : "実行",
                                      systemImage: model.isExecuting ? "pause.fill" : "play.fill")
                                    .font(.subheadline.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                                    .frame(height: 46)
                                    .background(.blue, in: RoundedRectangle(cornerRadius: 12))
                                    .foregroundStyle(.white)
                            }
                            .disabled(!model.canRun)

                            Button {
                                model.restartExecution()
                            } label: {
                                Label("再起動", systemImage: "arrow.counterclockwise")
                                    .font(.subheadline.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                                    .frame(height: 46)
                                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
                            }
                            .disabled(model.selectedAppID == nil || !model.hasRuntime)

                            Button(role: .destructive) {
                                model.stop()
                                showingGuestDisplay = false
                            } label: {
                                Label("停止", systemImage: "stop.fill")
                                    .font(.subheadline.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                                    .frame(height: 46)
                                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
                            }
                            .disabled(!model.hasRuntime)
                        }

                        HStack(spacing: 10) {
                            Image(systemName: "keyboard")
                                .foregroundStyle(.secondary)
                            GuestKeyboardTextField(
                                text: $guestTextInput,
                                isFirstResponder: $guestTextInputFocused
                            ) {
                                if model.sendTextToGuest(guestTextInput, includeEnter: true) {
                                    guestTextInput = ""
                                }
                            }
                            .frame(height: 22)
                            .accessibilityLabel("ゲストへ文字を入力")
                            Button {
                                if model.sendTextToGuest(guestTextInput) {
                                    guestTextInput = ""
                                }
                            } label: {
                                Image(systemName: "arrow.up.circle.fill")
                                    .font(.title2)
                            }
                            .disabled(guestTextInput.isEmpty)
                            .accessibilityLabel("文字を送信")
                        }
                        .padding(.horizontal, 13)
                        .padding(.vertical, 11)
                        .background(Color(uiColor: .secondarySystemBackground),
                                    in: RoundedRectangle(cornerRadius: 13))
                    }
                    .padding(.horizontal, 14)
                    .padding(.top, 10)
                    .padding(.bottom, 8)
                    .background(.bar)
                }
                .background(Color(uiColor: .systemBackground))
                .toolbar {
                    ToolbarItemGroup(placement: .keyboard) {
                        Spacer()
                        Button("キーボードを閉じる") {
                            guestTextInputFocused = false
                        }
                    }
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("閉じる") { showingGuestDisplay = false }
                    }
                }
                .navigationTitle("実行画面")
                .navigationBarTitleDisplayMode(.inline)
            }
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
                    model.importExecutable(url: url)
                }
            case .failure(let error):
                model.status = "ファイル選択エラー: " + error.localizedDescription
            }
        }
    }

    private var appLibrary: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("マイアプリ")
                            .font(.largeTitle.bold())
                        Text("Windowsアプリを選んで実行")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.top, 8)

                    HStack(spacing: 10) {
                        Image(systemName: model.hasRuntime ? "checkmark.circle.fill" : "cpu")
                            .foregroundStyle(model.hasRuntime ? .green : .secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(model.hasRuntime ? "実行環境の準備完了" : "実行環境は未起動")
                                .font(.subheadline.weight(.semibold))
                            Text(model.status)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                        }
                        Spacer(minLength: 0)
                    }
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 16))

                    HStack(spacing: 10) {
                        Image(systemName: "magnifyingglass")
                            .foregroundStyle(.secondary)
                        TextField("アプリを検索", text: $appSearchText)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        if !appSearchText.isEmpty {
                            Button {
                                appSearchText = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(12)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))

                    Picker("並べ替え", selection: $appSortOrder) {
                        ForEach(AppLibrarySortOrder.allCases) { order in
                            Text(order.rawValue).tag(order)
                        }
                    }
                    .pickerStyle(.segmented)

                    LazyVGrid(columns: columns, spacing: 14) {
                        if filteredAppEntries.isEmpty && !appSearchText.isEmpty {
                            ContentUnavailableView.search(text: appSearchText)
                                .gridCellColumns(2)
                        }
                        ForEach(filteredAppEntries) { entry in
                            VStack(alignment: .leading, spacing: 10) {
                                ZStack {
                                    RoundedRectangle(cornerRadius: 19)
                                        .fill(
                                            LinearGradient(
                                                colors: [Color.blue.opacity(0.22), Color.cyan.opacity(0.12)],
                                                startPoint: .topLeading,
                                                endPoint: .bottomTrailing
                                            )
                                        )
                                    Text(String(entry.fileName.prefix(2)).uppercased())
                                        .font(.system(size: 34, weight: .bold, design: .rounded))
                                        .foregroundStyle(.blue)
                                        .minimumScaleFactor(0.5)
                                        .lineLimit(1)
                                }
                                .frame(height: 112)

                                Text(entry.fileName)
                                    .font(.subheadline.weight(.semibold))
                                    .lineLimit(2)
                                    .frame(maxWidth: .infinity, minHeight: 38, alignment: .topLeading)

                                Label(
                                    model.selectedAppID == entry.id
                                        ? (model.isExecuting ? "実行中" : "読み込み済み")
                                        : "未読み込み",
                                    systemImage: model.selectedAppID == entry.id
                                        ? "checkmark.circle.fill" : "app"
                                )
                                .font(.caption)
                                .foregroundStyle(model.selectedAppID == entry.id ? .green : .secondary)

                                Text("実行回数: \\(entry.launchCount)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)

                                Button {
                                    if model.selectedAppID == entry.id && !model.isCompleted {
                                        model.toggleExecution()
                                    } else {
                                        model.loadLibraryEntry(entry)
                                    }
                                } label: {
                                    Label(
                                        model.selectedAppID == entry.id
                                            ? (model.isCompleted ? "再読み込み" : (model.isExecuting ? "一時停止" : "実行"))
                                            : "読み込む",
                                        systemImage: model.selectedAppID == entry.id
                                            ? (model.isCompleted ? "arrow.clockwise" : (model.isExecuting ? "pause.fill" : "play.fill"))
                                            : "arrow.down.circle"
                                    )
                                    .font(.subheadline.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                                }
                                .buttonStyle(.borderedProminent)
                                .disabled(model.isExecuting && model.selectedAppID != entry.id)
                            }
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 22))
                            .overlay {
                                RoundedRectangle(cornerRadius: 22)
                                    .strokeBorder(Color.primary.opacity(0.06))
                            }
                        }

                        Button {
                            showingFilePicker = true
                        } label: {
                            VStack(spacing: 12) {
                                Image(systemName: "plus")
                                    .font(.system(size: 30, weight: .medium))
                                    .foregroundStyle(.blue)
                                    .frame(height: 112)
                                    .frame(maxWidth: .infinity)
                                    .background(Color.blue.opacity(0.09), in: RoundedRectangle(cornerRadius: 19))
                                Text("EXEを追加")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                Text("Windowsアプリを読み込む")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                                Spacer(minLength: 0)
                            }
                            .padding(12)
                            .frame(maxWidth: .infinity, minHeight: 228, alignment: .top)
                            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 22))
                            .overlay {
                                RoundedRectangle(cornerRadius: 22)
                                    .strokeBorder(style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
                                    .foregroundStyle(Color.blue.opacity(0.35))
                            }
                        }
                        .buttonStyle(.plain)
                    }

                    if !model.guestWindows.isEmpty {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("実行中のウィンドウ")
                                .font(.headline)
                            Button {
                                showingGuestDisplay = true
                            } label: {
                                Label("Windowsアプリの画面を開く", systemImage: "arrow.up.left.and.arrow.down.right")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                        }
                    }

                    if model.canRun && !model.isExecuting {
                        Button {
                            model.runOneQuantum()
                        } label: {
                            Label("1ステップ実行（診断用）", systemImage: "forward.end.fill")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .padding(18)
            }
            .background(Color(uiColor: .systemGroupedBackground))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        selectedTab = 1
                    } label: {
                        Image(systemName: "folder")
                    }
                    .accessibilityLabel("ファイル")
                }
            }
        }
    }

    private var fileLibrary: some View {
        NavigationStack {
            List {
                Section("起動引数（任意）") {
                    TextField("例: l archive.7z", text: $model.commandLineArguments)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                    Text("EXEを読み込む前に指定してね。引用符で囲むと空白を含む引数も渡せるよ。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Section("Windows実行ファイル") {
                    if let fileName = model.selectedFileName {
                        Label {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(fileName)
                                Text("C:/WinCompat/" + fileName)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: "app")
                                .foregroundStyle(.blue)
                        }
                    } else {
                        ContentUnavailableView(
                            "EXEはまだないよ",
                            systemImage: "doc",
                            description: Text("Windows用のEXEを選択して追加してね")
                        )
                        .listRowBackground(Color.clear)
                    }

                    Button {
                        showingFilePicker = true
                    } label: {
                        Label("EXEを選択", systemImage: "plus")
                    }
                }

                Section("依存DLL") {
                    if model.importedDLLNames.isEmpty {
                        Text("DLLはまだ登録されていないよ")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(model.importedDLLNames, id: \.self) { name in
                            Label(name, systemImage: "doc.badge.gearshape")
                        }
                    }

                    Button {
                        showingDLLPicker = true
                    } label: {
                        Label("依存DLLを追加", systemImage: "plus")
                    }
                    .disabled(model.selectedFileName != nil)
                }

                Section {
                    Button(role: .destructive) {
                        model.stop()
                    } label: {
                        Label("実行を停止して環境を解放", systemImage: "stop.circle")
                    }
                    .disabled(!model.hasRuntime)
                } footer: {
                    Text("DLLはEXEを読み込む前に追加してね。現在の実装では一度に読み込めるEXEは1つだよ。")
                }
            }
            .navigationTitle("ファイル")
        }
    }

    private var diagnostics: some View {
        NavigationStack {
            List {
                Section("実行状態") {
                    LabeledContent("ランタイム", value: model.hasRuntime ? "初期化済み" : "未初期化")
                    LabeledContent("EXE", value: model.selectedFileName ?? "未選択")
                    LabeledContent("実行", value: model.isExecuting ? "実行中" : (model.isCompleted ? "完了" : "停止中"))
                    Text(model.status)
                        .font(.footnote)
                        .textSelection(.enabled)
                }

                Section("起動前互換性チェック") {
                    Text(model.preflightReport)
                        .font(.system(.footnote, design: .monospaced))
                        .textSelection(.enabled)
                }

                Section("メモリビューア") {
                    Text(model.memoryStatsReport)
                        .font(.system(.footnote, design: .monospaced))
                        .textSelection(.enabled)
                    Button {
                        model.refreshMemoryStats()
                    } label: {
                        Label("メモリ情報を更新", systemImage: "arrow.clockwise")
                    }
                    .disabled(!model.hasRuntime)
                }

                Section("GUI診断") {
                    Text(model.guiCommandDiagnostics)
                        .font(.system(.footnote, design: .monospaced))
                        .textSelection(.enabled)
                    LabeledContent("表示ウィンドウ", value: "\(model.guestWindows.count)")
                }

                Section("ログ") {
                    if let logURL = model.logFileURL {
                        Text(logURL.lastPathComponent)
                            .font(.footnote)
                            .textSelection(.enabled)
                        ShareLink(item: logURL) {
                            Label("ログファイルを共有", systemImage: "square.and.arrow.up")
                        }
                    } else {
                        Text("ログファイルを作成できなかったよ")
                            .foregroundStyle(.secondary)
                    }
                }

                Section {
                    Button {
                        model.runOneQuantum()
                    } label: {
                        Label("1クォンタム進める", systemImage: "forward.end.fill")
                    }
                    .disabled(!model.canRun || model.isExecuting)

                    Button {
                        model.toggleExecution()
                    } label: {
                        Label(model.isExecuting ? "一時停止" : "実行開始",
                              systemImage: model.isExecuting ? "pause.fill" : "play.fill")
                    }
                    .disabled(!model.canRun)
                }
            }
            .navigationTitle("診断")
        }
    }

    private var settings: some View {
        NavigationStack {
            List {
                Section("WinCompat") {
                    LabeledContent("対象", value: "Windows PE32+ / x64")
                    LabeledContent("実行方式", value: "互換ランタイム")
                    LabeledContent("画面表示", value: "ウィンドウ単位")
                }

                Section("操作") {
                    LabeledContent("アプリ", value: "EXEの追加と実行")
                    LabeledContent("ファイル", value: "EXE・依存DLLの管理")
                    LabeledContent("診断", value: "実行状態とログ")
                }

                Section("注意") {
                    Text("現在は互換性テスト中。未対応のWindows APIやx64命令を使うEXEは動かない場合があるよ。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("設定")
        }
    }
}
