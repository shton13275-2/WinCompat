import SwiftUI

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

    var body: some View {
        GeometryReader { geometry in
            ZStack {
                Color(uiColor: .secondarySystemBackground)

                ForEach(windows.indices, id: \.self) { index in
                    if windows[index].isVisible {
                        GuestWindowSurface(
                            window: $windows[index],
                            onInput: onInput
                        )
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
    var onInput: (UInt32, UInt64, Int32, Int32) -> Void
    @State private var dragTranslation: CGSize = .zero

    var body: some View {
        VStack(spacing: 0) {
            titleBar

            GuestWindowCanvas(commands: window.drawCommands)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color.white)
                .clipped()
                .gesture(
                    DragGesture(minimumDistance: 0)
                        .onEnded { value in
                            let movement = value.translation
                            guard abs(movement.width) <= 8,
                                  abs(movement.height) <= 8 else { return }
                            onInput(1, window.id,
                                    Int32(value.location.x),
                                    Int32(value.location.y))
                        }
                )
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
                onInput(2, window.id, 0, 0)
                window.isVisible = false
            } label: {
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
                case let .text(value, x, y):
                    context.draw(
                        Text(value)
                            .font(.system(size: 14))
                            .foregroundColor(.primary),
                        at: CGPoint(x: x, y: y),
                        anchor: .topLeading
                    )
                case let .fillRect(x, y, width, height, red, green, blue, alpha):
                    let rect = CGRect(x: x, y: y, width: width, height: height)
                    context.fill(
                        Path(rect),
                        with: .color(Color(.sRGB, red: red, green: green,
                                           blue: blue, opacity: alpha))
                    )
                case let .strokeRect(x, y, width, height, red, green, blue, alpha, lineWidth):
                    let rect = CGRect(x: x, y: y, width: width, height: height)
                    context.stroke(
                        Path(rect),
                        with: .color(Color(.sRGB, red: red, green: green,
                                           blue: blue, opacity: alpha)),
                        lineWidth: lineWidth
                    )
                }
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Guest application content")
    }
}
