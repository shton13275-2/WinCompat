import SwiftUI

/// A host-independent description of a guest window.
/// Coordinates and dimensions are expressed in points in the window's client area.
struct GuestWindowSnapshot: Identifiable {
    let id: UUID
    var title: String
    var width: CGFloat
    var height: CGFloat
    var offsetX: CGFloat
    var offsetY: CGFloat
    var isVisible: Bool
    var isMinimized: Bool
    var drawCommands: [GuestDrawCommand]

    init(
        id: UUID = UUID(),
        title: String,
        width: CGFloat = 480,
        height: CGFloat = 320,
        offsetX: CGFloat = 0,
        offsetY: CGFloat = 0,
        isVisible: Bool = true,
        isMinimized: Bool = false,
        drawCommands: [GuestDrawCommand] = []
    ) {
        self.id = id
        self.title = title
        self.width = max(160, width)
        self.height = max(120, height)
        self.offsetX = offsetX
        self.offsetY = offsetY
        self.isVisible = isVisible
        self.isMinimized = isMinimized
        self.drawCommands = drawCommands
    }
}

/// Basic drawing primitives that a future Win32 GDI adapter can emit.
enum GuestDrawCommand {
    case fillRect(x: CGFloat, y: CGFloat, width: CGFloat, height: CGFloat,
                  red: Double, green: Double, blue: Double, alpha: Double)
    case strokeRect(x: CGFloat, y: CGFloat, width: CGFloat, height: CGFloat,
                    red: Double, green: Double, blue: Double, alpha: Double,
                    lineWidth: CGFloat)
    case text(String, x: CGFloat, y: CGFloat, size: CGFloat,
              red: Double, green: Double, blue: Double, alpha: Double)
}

struct GuestWindowHost: View {
    @Binding var windows: [GuestWindowSnapshot]

    var body: some View {
        GeometryReader { geometry in
            ZStack {
                Color(uiColor: .secondarySystemBackground)

                ForEach(windows.indices, id: \.self) { index in
                    if windows[index].isVisible && !windows[index].isMinimized {
                        GuestWindowSurface(window: $windows[index])
                            .position(
                                x: geometry.size.width / 2 + windows[index].offsetX,
                                y: geometry.size.height / 2 + windows[index].offsetY
                            )
                    }
                }
            }
            .clipped()
        }
    }
}

private struct GuestWindowSurface: View {
    @Binding var window: GuestWindowSnapshot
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
            Image(systemName: "app")
                .font(.system(size: 12, weight: .semibold))
            Text(window.title.isEmpty ? "Windows Application" : window.title)
                .font(.system(size: 13, weight: .semibold))
                .lineLimit(1)
            Spacer(minLength: 8)

            Button {
                window.isMinimized = true
            } label: {
                Image(systemName: "minus")
                    .font(.system(size: 10, weight: .bold))
                    .frame(width: 24, height: 24)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Minimize window")

            Button {
                window.isVisible = false
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 10, weight: .bold))
                    .frame(width: 24, height: 24)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Close window")
        }
        .foregroundStyle(.primary)
        .padding(.horizontal, 10)
        .frame(height: 34)
        .background(Color(uiColor: .tertiarySystemBackground))
        .contentShape(Rectangle())
        .gesture(
            DragGesture()
                .onChanged { value in
                    dragTranslation = value.translation
                }
                .onEnded { value in
                    window.offsetX += value.translation.width
                    window.offsetY += value.translation.height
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
                case let .fillRect(x, y, width, height, red, green, blue, alpha):
                    let rect = CGRect(x: x, y: y, width: width, height: height)
                    context.fill(
                        Path(rect),
                        with: .color(Color(red: red, green: green, blue: blue, opacity: alpha))
                    )

                case let .strokeRect(x, y, width, height, red, green, blue, alpha, lineWidth):
                    let rect = CGRect(x: x, y: y, width: width, height: height)
                    context.stroke(
                        Path(rect),
                        with: .color(Color(red: red, green: green, blue: blue, opacity: alpha)),
                        lineWidth: lineWidth
                    )

                case let .text(value, x, y, size, red, green, blue, alpha):
                    let text = Text(value)
                        .font(.system(size: max(1, size)))
                        .foregroundColor(Color(red: red, green: green, blue: blue, opacity: alpha))
                    context.draw(text, at: CGPoint(x: x, y: y), anchor: .topLeading)
                }
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Guest application content")
    }
}
