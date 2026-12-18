import SwiftUI
import UIKit

private enum GuestWindowLayout {
    static let titleBarHeight: CGFloat = 44
    static let closeTargetWidth: CGFloat = 44
}

struct GuestEditControlSnapshot: Identifiable {
    let id: UInt64
    var x: CGFloat
    var y: CGFloat
    var width: CGFloat
    var height: CGFloat
    var text: String
    var isVisible: Bool
    var isEditable: Bool
}

struct GuestWindowSnapshot: Identifiable {
    let id: UInt64
    var title: String
    var width: CGFloat
    var height: CGFloat
    var offsetX: CGFloat
    var offsetY: CGFloat
    var isVisible: Bool
    var isUserResized: Bool
    var drawCommands: [GuestDrawCommand]
    var editControls: [GuestEditControlSnapshot]

    init(
        id: UInt64,
        title: String,
        width: CGFloat = 480,
        height: CGFloat = 320,
        offsetX: CGFloat = 0,
        offsetY: CGFloat = 0,
        isVisible: Bool = true,
        isUserResized: Bool = false,
        drawCommands: [GuestDrawCommand] = [],
        editControls: [GuestEditControlSnapshot] = []
    ) {
        self.id = id
        self.title = title
        self.width = max(1, width)
        self.height = max(1, height)
        self.offsetX = offsetX
        self.offsetY = offsetY
        self.isVisible = isVisible
        self.isUserResized = isUserResized
        self.drawCommands = drawCommands
        self.editControls = editControls
    }
}

enum GuestDrawCommand {
    case text(String, x: CGFloat, y: CGFloat,
              red: Double, green: Double, blue: Double, alpha: Double)
    case fillRect(x: CGFloat, y: CGFloat, width: CGFloat, height: CGFloat,
                  red: Double, green: Double, blue: Double, alpha: Double)
    case strokeRect(x: CGFloat, y: CGFloat, width: CGFloat, height: CGFloat,
                    red: Double, green: Double, blue: Double, alpha: Double,
                    lineWidth: CGFloat)
}

struct GuestWindowHost: View {
    @Binding var windows: [GuestWindowSnapshot]
    var onInput: (UInt32, UInt64, Int32, Int32) -> Void
    var guestCursorStyle: Int = 0
    @State private var cursor = CGPoint(x: 180, y: 150)
    @State private var cursorIsClickable = false
    @State private var wheelRemainder: CGFloat = 0
    @State private var inputTrace = "入力待機中"

    var body: some View {
        GeometryReader { geometry in
            ZStack(alignment: .topLeading) {
                Color(uiColor: .secondarySystemBackground)

                TouchInputSurface(
                    onPan: { point, state in
                        handlePan(point, state: state, size: geometry.size)
                    },
                    onLeftTap: { point in
                        // Use the actual touch location for hit testing. The
                        // emulated cursor can lag behind a tap and otherwise
                        // route clicks to a previously selected control.
                        cursor = clamped(point, to: geometry.size)
                        cursorIsClickable = isClickableArea(cursor, size: geometry.size)
                        inputTrace = "1本指タップ検出"
                        send(type: 4, at: cursor, size: geometry.size)
                    },
                    onRightTap: { _ in
                        inputTrace = "2本指タップ検出"
                        send(type: 5, at: cursor, size: geometry.size)
                    },
                    onWheel: { _, delta in
                        inputTrace = "2本指スクロール検出: \(Int(delta))"
                        guard let window = windowAt(cursor, size: geometry.size) else {
                            wheelRemainder = 0
                            return
                        }
                        let windowTop = origin(of: window, size: geometry.size).y
                        guard cursor.y >= windowTop + GuestWindowLayout.titleBarHeight else {
                            wheelRemainder = 0
                            return
                        }
                        wheelRemainder += delta
                        let detents = max(-4, min(4, Int(wheelRemainder / 40)))
                        guard detents != 0 else { return }
                        wheelRemainder -= CGFloat(detents) * 40
                        send(
                            type: 6, at: cursor, size: geometry.size,
                            wheelDelta: CGFloat(-detents * 120)
                        )
                    }
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)

                ForEach(windows) { window in
                    if window.isVisible {
                        let scale = displayScale(for: window, within: geometry.size)
                        let windowOrigin = origin(of: window, size: geometry.size)
                        GuestWindowSurface(
                            window: window,
                            scale: scale,
                            editControls: window.editControls,
                            onResize: { width, height in
                                guard let index = windows.firstIndex(where: { $0.id == window.id }) else {
                                    return
                                }
                                windows[index].width = width
                                windows[index].height = height
                                windows[index].isUserResized = true
                            }
                        )
                        .position(
                            x: windowOrigin.x + window.width * scale.width / 2,
                            y: windowOrigin.y +
                                (window.height * scale.height + GuestWindowLayout.titleBarHeight) / 2
                        )
                    }
                }

                Image(systemName: (cursorIsClickable || guestCursorStyle == 1) ? "hand.point.up.left.fill" : "cursorarrow")
                    .font(.system(size: 22, weight: .bold))
                    .foregroundStyle(.black)
                    .shadow(color: .white, radius: 2)
                    .position(cursor)
                    .allowsHitTesting(false)


                Text(inputTrace)
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 5)
                    .background(.black.opacity(0.72), in: Capsule())
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomLeading)
                    .padding(8)
                    .allowsHitTesting(false)
            }
            .clipped()
            .onAppear {
                cursor = CGPoint(x: geometry.size.width / 2, y: geometry.size.height / 2)
                cursorIsClickable = isClickableArea(cursor, size: geometry.size)
            }
            .onChange(of: geometry.size) { newSize in
                cursor = clamped(cursor, to: newSize)
                cursorIsClickable = isClickableArea(cursor, size: newSize)
            }
        }
    }

    private func send(
        type: UInt32,
        at point: CGPoint,
        size: CGSize,
        wheelDelta: CGFloat = 0
    ) {
        // Resolve the topmost visible guest window without mutating the array
        // while it is being traversed.
        guard let window = windows.reversed().first(where: { candidate in
            guard candidate.isVisible else { return false }
            let candidateOrigin = origin(of: candidate, size: size)
            let scale = displayScale(for: candidate, within: size)
            return CGRect(origin: candidateOrigin,
                          size: CGSize(width: candidate.width * scale.width,
                                       height: candidate.height * scale.height +
                                        GuestWindowLayout.titleBarHeight))
                .contains(point)
        }) else {
            if type != 3 { inputTrace = "type \(type): ウィンドウ外" }
            return
        }

        let windowOrigin = origin(of: window, size: size)
        let scale = displayScale(for: window, within: size)
        bringToFront(window.id)
        if type == 4 &&
            point.y >= windowOrigin.y &&
            point.y <= windowOrigin.y + GuestWindowLayout.titleBarHeight &&
            point.x >= windowOrigin.x + window.width * scale.width -
                GuestWindowLayout.closeTargetWidth {
            onInput(2, window.id, 0, 0)
            return
        }
        // The simulated title bar belongs to the iOS window host. Only the
        // close affordance sends a guest event; it is not guest client area.
        if point.y < windowOrigin.y + GuestWindowLayout.titleBarHeight {
            if type != 3 { inputTrace = "type \(type): タイトルバー上" }
            return
        }

        var clientX = Int32((point.x - windowOrigin.x) / scale.width)
        var clientY = Int32(
            (point.y - windowOrigin.y - GuestWindowLayout.titleBarHeight) / scale.height
        )
        var targetWindowID = window.id
        if type == 3 || type == 4 || type == 5,
           let editControl = window.editControls.reversed().first(where: { control in
               guard control.isVisible else { return false }
               return CGRect(x: control.x, y: control.y,
                             width: control.width, height: control.height)
                   .contains(CGPoint(x: CGFloat(clientX), y: CGFloat(clientY)))
           }) {
            targetWindowID = editControl.id
            clientX -= Int32(editControl.x)
            clientY -= Int32(editControl.y)
        }
        if type != 3 {
            inputTrace = "送信 type=\(type) x=\(clientX) y=\(type == 6 ? Int32(wheelDelta) : clientY)"
        }
        onInput(type, targetWindowID, clientX,
                type == 6 ? Int32(wheelDelta) : clientY)
    }

    private func handlePan(
        _ point: CGPoint,
        state: UIGestureRecognizer.State,
        size: CGSize
    ) {
        switch state {
        case .began, .changed:
            cursor = clamped(
                CGPoint(x: cursor.x + point.x, y: cursor.y + point.y),
                to: size
            )
            cursorIsClickable = isClickableArea(cursor, size: size)
            send(type: 3, at: cursor, size: size)
        case .ended, .cancelled, .failed:
            break
        default:
            break
        }
    }

    private func windowAt(_ point: CGPoint, size: CGSize) -> GuestWindowSnapshot? {
        windows.reversed().first { window in
            guard window.isVisible else { return false }
            let scale = displayScale(for: window, within: size)
            return CGRect(origin: origin(of: window, size: size),
                          size: CGSize(width: window.width * scale.width,
                                       height: window.height * scale.height +
                                        GuestWindowLayout.titleBarHeight))
                .contains(point)
        }
    }

    // The host owns the title-bar close target and the modeled EDIT regions.
    // Other guest-drawn controls do not have semantic hit-testing yet.
    private func isClickableArea(_ point: CGPoint, size: CGSize) -> Bool {
        guard let window = windowAt(point, size: size) else { return false }
        let windowOrigin = origin(of: window, size: size)
        let scale = displayScale(for: window, within: size)
        let displayWidth = window.width * scale.width
        let closeRect = CGRect(
            x: windowOrigin.x + displayWidth - GuestWindowLayout.closeTargetWidth,
            y: windowOrigin.y,
            width: GuestWindowLayout.closeTargetWidth,
            height: GuestWindowLayout.titleBarHeight
        )
        if closeRect.contains(point) { return true }
        guard point.y >= windowOrigin.y + GuestWindowLayout.titleBarHeight else {
            return false
        }
        let clientPoint = CGPoint(
            x: (point.x - windowOrigin.x) / scale.width,
            y: (point.y - windowOrigin.y - GuestWindowLayout.titleBarHeight) / scale.height
        )
        return window.editControls.contains { control in
            control.isVisible && CGRect(
                x: control.x, y: control.y,
                width: control.width, height: control.height
            ).contains(clientPoint)
        }
    }
    private func bringToFront(_ windowID: UInt64) {
        guard let index = windows.firstIndex(where: { $0.id == windowID }),
              index != windows.count - 1 else { return }
        let window = windows.remove(at: index)
        windows.append(window)
    }

    private func origin(of window: GuestWindowSnapshot, size: CGSize) -> CGPoint {
        let scale = displayScale(for: window, within: size)
        let displayWidth = window.width * scale.width
        let displayHeight = window.height * scale.height + GuestWindowLayout.titleBarHeight
        return CGPoint(
            x: min(max(0, window.offsetX), max(0, size.width - displayWidth)),
            y: min(max(0, window.offsetY), max(0, size.height - displayHeight))
        )
    }

    private func displayScale(for window: GuestWindowSnapshot, within size: CGSize) -> CGSize {
        let availableWidth = max(1, size.width - 16)
        let availableHeight = max(1, size.height - 16 - GuestWindowLayout.titleBarHeight)
        if size.width > size.height && !window.isUserResized {
            // Unresized windows expand to the available landscape width.
            return CGSize(
                width: availableWidth / window.width,
                height: min(1, availableHeight / window.height)
            )
        }
        let uniformScale = min(
            1,
            min(availableWidth / window.width, availableHeight / window.height)
        )
        return CGSize(width: uniformScale, height: uniformScale)
    }

    private func clamped(_ point: CGPoint, to size: CGSize) -> CGPoint {
        CGPoint(
            x: min(max(0, point.x), size.width),
            y: min(max(0, point.y), size.height)
        )
    }
}

private struct TouchInputSurface: UIViewRepresentable {
    var onPan: (CGPoint, UIGestureRecognizer.State) -> Void
    var onLeftTap: (CGPoint) -> Void
    var onRightTap: (CGPoint) -> Void
    var onWheel: (CGPoint, CGFloat) -> Void

    func makeUIView(context: Context) -> TouchCaptureView {
        let view = TouchCaptureView()
        view.backgroundColor = .clear
        view.isMultipleTouchEnabled = true
        view.onPan = onPan
        view.onLeftTap = onLeftTap
        view.onRightTap = onRightTap
        view.onWheel = onWheel
        return view
    }

    func updateUIView(_ view: TouchCaptureView, context: Context) {
        view.onPan = onPan
        view.onLeftTap = onLeftTap
        view.onRightTap = onRightTap
        view.onWheel = onWheel
    }
}

private final class TouchCaptureView: UIView, UIGestureRecognizerDelegate {
    var onPan: ((CGPoint, UIGestureRecognizer.State) -> Void)?
    var onLeftTap: ((CGPoint) -> Void)?
    var onRightTap: ((CGPoint) -> Void)?
    var onWheel: ((CGPoint, CGFloat) -> Void)?

    override init(frame: CGRect) {
        super.init(frame: frame)
        let oneFingerPan = UIPanGestureRecognizer(target: self, action: #selector(handleOneFingerPan(_:)))
        oneFingerPan.minimumNumberOfTouches = 1
        oneFingerPan.maximumNumberOfTouches = 1
        oneFingerPan.delegate = self
        addGestureRecognizer(oneFingerPan)

        let twoFingerPan = UIPanGestureRecognizer(target: self, action: #selector(handleTwoFingerPan(_:)))
        twoFingerPan.minimumNumberOfTouches = 2
        twoFingerPan.maximumNumberOfTouches = 2
        twoFingerPan.delegate = self
        addGestureRecognizer(twoFingerPan)

        let oneFingerTap = UITapGestureRecognizer(target: self, action: #selector(handleOneFingerTap(_:)))
        oneFingerTap.numberOfTouchesRequired = 1
        oneFingerTap.delegate = self
        addGestureRecognizer(oneFingerTap)

        let twoFingerTap = UITapGestureRecognizer(target: self, action: #selector(handleTwoFingerTap(_:)))
        twoFingerTap.numberOfTouchesRequired = 2
        twoFingerTap.delegate = self
        addGestureRecognizer(twoFingerTap)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    @objc private func handleOneFingerPan(_ gesture: UIPanGestureRecognizer) {
        guard [.began, .changed, .ended, .cancelled, .failed].contains(gesture.state) else {
            return
        }
        let delta = gesture.translation(in: self)
        onPan?(delta, gesture.state)
        if gesture.state == .changed {
            gesture.setTranslation(.zero, in: self)
        }
    }

    @objc private func handleTwoFingerPan(_ gesture: UIPanGestureRecognizer) {
        guard gesture.state == .changed else { return }
        let delta = gesture.translation(in: self)
        if abs(delta.y) >= 1 { onWheel?(gesture.location(in: self), delta.y) }
        gesture.setTranslation(.zero, in: self)
    }

    @objc private func handleOneFingerTap(_ gesture: UITapGestureRecognizer) {
        onLeftTap?(gesture.location(in: self))
    }
    @objc private func handleTwoFingerTap(_ gesture: UITapGestureRecognizer) {
        onRightTap?(gesture.location(in: self))
    }

    func gestureRecognizer(
        _ gestureRecognizer: UIGestureRecognizer,
        shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
    ) -> Bool { true }
}

private struct GuestWindowSurface: View {
    let window: GuestWindowSnapshot
    let scale: CGSize
    let editControls: [GuestEditControlSnapshot]
    var onResize: (CGFloat, CGFloat) -> Void
    @State private var resizeStart: CGSize?
    @State private var resizeStartScale: CGSize?

    var body: some View {
        VStack(spacing: 0) {
            titleBar
            GuestWindowCanvas(
                commands: window.drawCommands,
                editControls: editControls,
                scale: scale
            )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color.white)
                .clipped()
        }
        .frame(
            width: window.width * scale.width,
            height: window.height * scale.height + GuestWindowLayout.titleBarHeight
        )
        .background(Color.white)
        .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .stroke(Color.primary.opacity(0.18), lineWidth: 1)
        }
        .shadow(color: .black.opacity(0.22), radius: 12, y: 5)
        .allowsHitTesting(false)
        .overlay(alignment: .bottomTrailing) {
            Image(systemName: "arrow.up.left.and.arrow.down.right")
                .font(.system(size: 11, weight: .bold))
                .foregroundStyle(.secondary)
                .frame(width: 28, height: 28)
                .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 7))
                .contentShape(Rectangle())
                .gesture(
                    DragGesture(minimumDistance: 1)
                        .onChanged { value in
                            if resizeStart == nil {
                                resizeStart = CGSize(width: window.width, height: window.height)
                                resizeStartScale = scale
                            }
                            guard let start = resizeStart, let startScale = resizeStartScale else { return }
                            let newWidth = min(1600, max(240, start.width + value.translation.width / max(0.1, startScale.width)))
                            let newHeight = min(1200, max(120, start.height + value.translation.height / max(0.1, startScale.height)))
                            onResize(newWidth, newHeight)
                        }
                        .onEnded { _ in resizeStart = nil; resizeStartScale = nil }
                )
                .accessibilityLabel("ウィンドウサイズを変更")
                .padding(3)
        }
    }

    private var titleBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "app").font(.system(size: 12, weight: .semibold))
            Text(window.title.isEmpty ? "Windows Application" : window.title)
                .font(.system(size: 13, weight: .semibold)).lineLimit(1)
            Spacer(minLength: 8)
            Image(systemName: "xmark")
                .font(.system(size: 10, weight: .bold))
                .frame(width: GuestWindowLayout.closeTargetWidth,
                       height: GuestWindowLayout.titleBarHeight)
                .contentShape(Rectangle())
                .accessibilityHidden(true)
        }
        .foregroundStyle(.primary)
        .padding(.horizontal, 10)
        .frame(height: GuestWindowLayout.titleBarHeight)
        .background(Color(uiColor: .tertiarySystemBackground))
        .contentShape(Rectangle())
    }
}

private struct GuestWindowCanvas: View {
    let commands: [GuestDrawCommand]
    let editControls: [GuestEditControlSnapshot]
    let scale: CGSize
    var body: some View {
        Canvas { context, _ in
            var drawingContext = context
            drawingContext.scaleBy(x: scale.width, y: scale.height)
            for command in commands {
                switch command {
                case let .text(value, x, y, red, green, blue, alpha):
                    drawingContext.draw(
                        Text(value)
                            .font(.system(size: 14))
                            .foregroundColor(
                                Color(.sRGB, red: red, green: green, blue: blue, opacity: alpha)
                            ),
                        at: CGPoint(x: x, y: y),
                        anchor: .topLeading
                    )
                case let .fillRect(x, y, width, height, red, green, blue, alpha):
                    drawingContext.fill(
                        Path(CGRect(x: x, y: y, width: width, height: height)),
                        with: .color(Color(
                            .sRGB, red: red, green: green, blue: blue, opacity: alpha
                        ))
                    )
                case let .strokeRect(x, y, width, height, red, green, blue, alpha, lineWidth):
                    drawingContext.stroke(
                        Path(CGRect(x: x, y: y, width: width, height: height)),
                        with: .color(Color(
                            .sRGB, red: red, green: green, blue: blue, opacity: alpha
                        )),
                        lineWidth: lineWidth
                    )
                }
            }
            for control in editControls where control.isVisible {
                let rect = CGRect(
                    x: control.x, y: control.y,
                    width: control.width, height: control.height
                )
                drawingContext.fill(Path(rect), with: .color(.white))
                drawingContext.stroke(
                    Path(rect),
                    with: .color(Color(.sRGB, red: 0.42, green: 0.44, blue: 0.47)),
                    lineWidth: 1
                )
                if !control.text.isEmpty {
                    drawingContext.draw(
                        Text(control.text)
                            .font(.system(size: 14))
                            .foregroundColor(.black),
                        at: CGPoint(x: control.x + 4, y: control.y + 3),
                        anchor: .topLeading
                    )
                }
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Guest application content")
    }
}
