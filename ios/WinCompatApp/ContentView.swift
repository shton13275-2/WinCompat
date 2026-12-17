import SwiftUI
import UniformTypeIdentifiers

@MainActor
final class RuntimeController: ObservableObject {
    private static let maximumGuestWindows = 16
    private static let maximumDrawCommandsPerWindow = 2048

    @Published var status = "EXEファイルを選択してね"
    @Published var selectedFileName: String?
    @Published var importedDLLNames: [String] = []
    @Published var hasRuntime = false
    @Published var canRun = false
    @Published var isExecuting = false
    @Published var isCompleted = false
    @Published var guestWindows: [GuestWindowSnapshot] = []
    @Published var guiCommandDiagnostics = "GUI commands: none received"
    @Published var guestCursorStyle = 0
    @Published private(set) var logFileURL: URL?

    private var guiCommandTotals = [Int](repeating: 0, count: 13)

    private var runtime: OpaquePointer?
    private var executionTask: Task<Void, Never>?
    private var executionGeneration: UInt64 = 0
    private var keyboardTargetWindowID: UInt64?

    init() {
        prepareLogFile()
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
                log("EXE load failed: " + message)
                return
            }

            selectedFileName = url.lastPathComponent
            log("Loaded EXE: \(url.lastPathComponent), bytes=\(data.count)")
            canRun = true
            isCompleted = false
            status = "読み込み完了。「実行開始」でウィンドウを表示できるよ"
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

    func isTextInputControl(_ windowID: UInt64) -> Bool {
        guestWindows.contains { window in
            window.isVisible && window.editControls.contains { control in
                control.id == windowID && control.isVisible && control.isEditable
            }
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

    func runOneQuantum() {
        guard let runtime, canRun else { return }
        let clockResult = wc_runtime_advance_virtual_time(runtime, 16)
        guard clockResult == WC_RUNTIME_OK.rawValue else {
            status = "仮想時間を進められなかったよ: " +
                String(cString: wc_runtime_last_error(runtime))
            log("Execution failed: " + status)
            canRun = false
            return
        }
        var exitCode: UInt64 = 0
        let result = wc_runtime_run_quantum(runtime, 10_000, &exitCode)
        pollGUICommands()

        if result == WC_RUNTIME_YIELDED.rawValue {
            status = "実行中（次の実行単位を待ってる）"
        } else if result == WC_RUNTIME_COMPLETED.rawValue {
            canRun = false
            isCompleted = true
            status = "実行完了。終了コード: \(exitCode)"
            log("Execution completed: exitCode=\(exitCode)")
        } else {
            status = "実行エラー: " + String(cString: wc_runtime_last_error(runtime))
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
        importedDLLNames = []
        guestWindows = []
        keyboardTargetWindowID = nil
        status = "停止してランタイムを解放したよ"
        log("Runtime stopped and released")
    }
}

struct ContentView: View {
    @StateObject private var model = RuntimeController()
    @State private var showingFilePicker = false
    @State private var showingDLLPicker = false
    @State private var showingGuestDisplay = false
    @State private var guestTextInput = ""
    @FocusState private var guestTextInputFocused: Bool

    var body: some View {
        NavigationStack {
            ScrollView {
            VStack(spacing: 18) {
                Image(systemName: "app.badge.checkmark")
                    .font(.system(size: 48))
                    .foregroundStyle(.blue)
                    .padding(18)
                    .glassEffect(.regular, in: Circle())

                Text("WinCompat")
                    .font(.largeTitle.bold())

                Text("Windows PE32+ EXE の実行テスト")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                GroupBox("選択中のEXE") {
                    Text(model.selectedFileName ?? "未選択")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .glassEffect(.regular, in: RoundedRectangle(cornerRadius: 20))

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
                .glassEffect(.regular, in: RoundedRectangle(cornerRadius: 20))

                GroupBox("Windows GUI") {
                    if model.guestWindows.isEmpty {
                        Text("EXEがウィンドウを生成すると、ここに表示されるよ")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        VStack(alignment: .trailing, spacing: 8) {
                            Button {
                                showingGuestDisplay = true
                            } label: {
                                Label("全画面で表示", systemImage: "arrow.up.left.and.arrow.down.right")
                                    .font(.footnote)
                            }
                            GuestWindowHost(windows: $model.guestWindows, guestCursorStyle: model.guestCursorStyle) { type, id, x, y in
                                model.postGUIInput(type: type, windowID: id, x: x, y: y)
                            }
                            .frame(height: 360)
                        }
                    }
                }
                .glassEffect(.regular, in: RoundedRectangle(cornerRadius: 20))

                GroupBox("診断ログ") {
                    VStack(alignment: .leading, spacing: 8) {
                        if let logURL = model.logFileURL {
                            Text(logURL.lastPathComponent)
                                .font(.footnote)
                                .textSelection(.enabled)
                            ShareLink(item: logURL) {
                                Label("ログファイルを共有", systemImage: "square.and.arrow.up")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.glass)
                        } else {
                            Text("ログファイルを作成できなかったよ")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .glassEffect(.regular, in: RoundedRectangle(cornerRadius: 20))

                GroupBox("実行状態") {
                    Text(model.status)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }
                .glassEffect(.regular, in: RoundedRectangle(cornerRadius: 20))

                Button {
                    showingDLLPicker = true
                } label: {
                    Label("依存DLLを追加", systemImage: "doc.badge.plus")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.glass)
                .disabled(model.selectedFileName != nil)

                Button {
                    showingFilePicker = true
                } label: {
                    Label("EXEを選択", systemImage: "doc")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.glassProminent)

                Button {
                    model.toggleExecution()
                } label: {
                    Label(
                        model.isExecuting ? "一時停止" : "実行開始",
                        systemImage: model.isExecuting ? "pause.fill" : "play.fill"
                    )
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.glass)
                .disabled(!model.canRun)

                Button {
                    model.runOneQuantum()
                } label: {
                    Label("1クォンタム進める", systemImage: "forward.end.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.glass)
                .disabled(!model.canRun || model.isExecuting)

                Button(role: .destructive) {
                    model.stop()
                } label: {
                    Label("停止・解放", systemImage: "stop.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.glass)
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
        .fullScreenCover(isPresented: $showingGuestDisplay) {
            NavigationView {
                VStack(spacing: 0) {
                    GuestWindowHost(windows: $model.guestWindows, guestCursorStyle: model.guestCursorStyle) { type, id, x, y in
                        if type == 4 {
                            guestTextInputFocused = model.isTextInputControl(id)
                        }
                        model.postGUIInput(type: type, windowID: id, x: x, y: y)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)

                    VStack(alignment: .leading, spacing: 2) {
                        Text(model.status)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(model.guiCommandDiagnostics)
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    .lineLimit(2)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal)

                    HStack(spacing: 10) {
                        TextField("ゲストへ文字を入力", text: $guestTextInput)
                            .textFieldStyle(.roundedBorder)
                            .textInputAutocapitalization(.never)
                            .focused($guestTextInputFocused)
                            .submitLabel(.send)
                            .onSubmit {
                                if model.sendTextToGuest(guestTextInput, includeEnter: true) {
                                    guestTextInput = ""
                                }
                            }
                        Button("送信") {
                            if model.sendTextToGuest(guestTextInput) {
                                guestTextInput = ""
                            }
                        }
                        .disabled(guestTextInput.isEmpty)
                    }
                    .padding()
                    .background(Color(uiColor: .secondarySystemBackground))
                }
                .toolbar {
                    ToolbarItemGroup(placement: .keyboard) {
                        Spacer()
                        Button("キーボードを閉じる") {
                            guestTextInputFocused = false
                        }
                    }
                }
                .navigationTitle("ゲスト画面")
                .navigationBarTitleDisplayMode(.inline)
                .navigationBarItems(
                    leading: Button {
                        model.toggleExecution()
                    } label: {
                        Image(systemName: model.isExecuting ? "pause.fill" : "play.fill")
                    }
                    .disabled(!model.canRun)
                    .accessibilityLabel(model.isExecuting ? "一時停止" : "実行開始"),
                    trailing: Button("閉じる") { showingGuestDisplay = false }
                )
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
                    model.load(url: url)
                }
            case .failure(let error):
                model.status = "ファイル選択エラー: " + error.localizedDescription
            }
        }
        .background {
            LinearGradient(
                colors: [
                    Color.blue.opacity(0.08),
                    Color.cyan.opacity(0.04),
                    Color.clear
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            .ignoresSafeArea()
        }
        .tint(.blue)
    }
}
