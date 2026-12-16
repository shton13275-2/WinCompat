import SwiftUI
import UIKit

struct GuestWindowSnapshot: Identifiable {
    let id: UInt64
    var title: String
    var width: CGFloat
    var height: CGFloat
    var offsetX: CGFloat
    var offsetY: CGFloat
    var isVisible: Bool
    var drawCommands: [GuestDrawCommand]

    init(
        id: UInt64,
        title: String,
        width: CGFloat = 480,
        height: CGFloat = 320,
        offsetX: CGFloat = 0,
        offsetY: CGFloat = 0,
        isVisible: Bool = true,
        drawCommands: [GuestDrawCommand] = []
    ) {
        self.id = id
        self.title = title
        self.width = max(160, width)
        self.height = max(120, height)
        self.offsetX = offsetX
        self.offsetY = offsetY
        self.isVisible = isVisible
        self.drawCommands = drawCommands
    }
}

enum GuestDrawCommand {
    case text(String, x: CGFloat, y: CGFloat)
    case fillRect(x: CGFloat, y: CGFloat, width: CGFloat, height: CGFloat,
                  red: Double, green: Double, blue: Double, alpha: Double)
    case strokeRect(x: CGFloat, y: CGFloat, width: CGFloat, height: CGFloat,
                    red: Double, green: Double, blue: Double, alpha: Double,
                    lineWidth: CGFloat)
}

struct GuestWindowHost: View {
    @Binding var windows: [GuestWindowSnapshot]
    var onInput: (UInt32, UInt64, Int32, Int32) -> Void
    @State private var cursor = CGPoint(x: 180, y: 150)

    var body: some View {
        GeometryReader { geometry in
            ZStack(alignment: .topLeading) {
                Color(uiColor: .secondarySystemBackground)

                ForEach(windows.indices, id: \.self) { index in
                    if windows[index].isVisible {
                        GuestWindowSurface(
                            window: $windows[index],
                            onClose: { onInput(2, windows[index].id, 0, 0) }
                        )
                        .position(
                            x: geometry.size.width / 2 + windows[index].offsetX,
                            y: geometry.size.height / 2 + windows[index].offsetY
                        )
                    }
                }

                Image(systemName: "cursorarrow")
                    .font(.system(size: 22, weight: .bold))
                    .foregroundStyle(.black)
                    .shadow(color: .white, radius: 2)
                    .position(cursor)
                    .allowsHitTesting(false)

                TouchInputSurface(
                    onMove: { delta in
                        cursor.x = min(max(0, cursor.x + delta.width), geometry.size.width)
                        cursor.y = min(max(0, cursor.y + delta.height), geometry.size.height)
                        send(type: 3, at: cursor, size: geometry.size)
                    },
                    onLeftTap: { send(type: 4, at: cursor, size: geometry.size) },
                    onRightTap: { send(type: 5, at: cursor, size: geometry.size) },
                    onWheel: { delta in
                        send(type: 6, at: cursor, size: geometry.size, wheelDelta: delta)
                    }
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .clipped()
            .onAppear {
                cursor = CGPoint(x: geometry.size.width / 2, y: geometry.size.height / 2)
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
            let origin = CGPoint(
                x: size.width / 2 + candidate.offsetX - candidate.width / 2,
                y: size.height / 2 + candidate.offsetY - candidate.height / 2
            )
            return CGRect(origin: origin,
                          size: CGSize(width: candidate.width, height: candidate.height))
                .contains(point)
        }) else { return }

        let origin = CGPoint(
            x: size.width / 2 + window.offsetX - window.width / 2,
            y: size.height / 2 + window.offsetY - window.height / 2
        )
        if type == 4 &&
            point.y >= origin.y && point.y <= origin.y + 36 &&
            point.x >= origin.x + window.width - 38 {
            onInput(2, window.id, 0, 0)
            windows.removeAll { $0.id == window.id }
            return
        }

        let clientX = Int32(point.x - origin.x)
        let clientY = Int32(point.y - origin.y - 36)
        onInput(type, window.id, clientX, type == 6 ? Int32(wheelDelta) : clientY)
    }
}

private struct TouchInputSurface: UIViewRepresentable {
    var onMove: (CGSize) -> Void
    var onLeftTap: () -> Void
    var onRightTap: () -> Void
    var onWheel: (CGFloat) -> Void

    func makeUIView(context: Context) -> TouchCaptureView {
        let view = TouchCaptureView()
        view.backgroundColor = .clear
        view.isMultipleTouchEnabled = true
        view.onMove = onMove
        view.onLeftTap = onLeftTap
        view.onRightTap = onRightTap
        view.onWheel = onWheel
        return view
    }

    func updateUIView(_ view: TouchCaptureView, context: Context) {
        view.onMove = onMove
        view.onLeftTap = onLeftTap
        view.onRightTap = onRightTap
        view.onWheel = onWheel
    }
}

private final class TouchCaptureView: UIView, UIGestureRecognizerDelegate {
    var onMove: ((CGSize) -> Void)?
    var onLeftTap: (() -> Void)?
    var onRightTap: (() -> Void)?
    var onWheel: ((CGFloat) -> Void)?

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

        let oneFingerTap = UITapGestureRecognizer(target: self, action: #selector(handleOneFingerTap))
        oneFingerTap.numberOfTouchesRequired = 1
        oneFingerTap.delegate = self
        addGestureRecognizer(oneFingerTap)

        let twoFingerTap = UITapGestureRecognizer(target: self, action: #selector(handleTwoFingerTap))
        twoFingerTap.numberOfTouchesRequired = 2
        twoFingerTap.delegate = self
        addGestureRecognizer(twoFingerTap)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    @objc private func handleOneFingerPan(_ gesture: UIPanGestureRecognizer) {
        guard gesture.state == .changed else { return }
        let delta = gesture.translation(in: self)
        onMove?(CGSize(width: delta.x, height: delta.y))
        gesture.setTranslation(.zero, in: self)
    }

    @objc private func handleTwoFingerPan(_ gesture: UIPanGestureRecognizer) {
        guard gesture.state == .changed else { return }
        let delta = gesture.translation(in: self)
        if abs(delta.y) >= 1 { onWheel?(delta.y) }
        gesture.setTranslation(.zero, in: self)
    }

    @objc private func handleOneFingerTap() { onLeftTap?() }
    @objc private func handleTwoFingerTap() { onRightTap?() }

    func gestureRecognizer(
        _ gestureRecognizer: UIGestureRecognizer,
        shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
    ) -> Bool { true }
}

private struct GuestWindowSurface: View {
    @Binding var window: GuestWindowSnapshot
    var onClose: () -> Void
    @State private var dragTranslation: CGSize = .zero

    var body: some View {
        VStack(spacing: 0) {
            titleBar
            GuestWindowCanvas(commands: window.drawCommands)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color.white)
                .clipped()
        }
        .frame(width: window.width, height: window.height)
        .background(Color.white)
        .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .stroke(Color.primary.opacity(0.18), lineWidth: 1)
        }
        .shadow(color: .black.opacity(0.22), radius: 12, y: 5)
        .offset(dragTranslation)
    }

    private var titleBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "app").font(.system(size: 12, weight: .semibold))
            Text(window.title.isEmpty ? "Windows Application" : window.title)
                .font(.system(size: 13, weight: .semibold)).lineLimit(1)
            Spacer(minLength: 8)
            Button(action: onClose) {
                Image(systemName: "xmark")
                    .font(.system(size: 10, weight: .bold))
                    .frame(width: 28, height: 28)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Close window")
        }
        .foregroundStyle(.primary)
        .padding(.horizontal, 10)
        .frame(height: 36)
        .background(Color(uiColor: .tertiarySystemBackground))
        .contentShape(Rectangle())
        .gesture(
            DragGesture(minimumDistance: 5)
                .onChanged { dragTranslation = $0.translation }
                .onEnded {
                    window.offsetX += $0.translation.width
                    window.offsetY += $0.translation.height
                    dragTranslation = .zero
                }
        )
    }
}

private struct GuestWindowCanvas: View {
    let commands: [GuestDrawCommand]
    var body: some View {
        Canvas { context, _ in
            for command in commands {
                switch command {
                case let .text(value, x, y):
                    context.draw(Text(value).font(.system(size: 14)).foregroundColor(.primary),
                                 at: CGPoint(x: x, y: y), anchor: .topLeading)
                case let .fillRect(x, y, width, height, red, green, blue, alpha):
                    context.fill(Path(CGRect(x: x, y: y, width: width, height: height)),
                                 with: .color(Color(.sRGB, red: red, green: green, blue: blue, opacity: alpha)))
                case let .strokeRect(x, y, width, height, red, green, blue, alpha, lineWidth):
                    context.stroke(Path(CGRect(x: x, y: y, width: width, height: height)),
                                   with: .color(Color(.sRGB, red: red, green: green, blue: blue, opacity: alpha)),
                                   lineWidth: lineWidth)
                }
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Guest application content")
    }
}
