import SwiftUI
import XunKernel

struct ContentView: View {
    @State private var controller = TunnelController()

    var body: some View {
        NavigationStack {
            Form {
                Section("Status") {
                    LabeledContent("Tunnel", value: controller.statusText)
                    if !controller.lastError.isEmpty {
                        Text(controller.lastError)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                Section("Node") {
                    ForEach(controller.availableNodes) { node in
                        Button {
                            controller.selectNode(named: node.name)
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(node.name)
                                    Text(node.subtitle)
                                        .font(.footnote)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if controller.configuration.selectedNodeName == node.name {
                                    Image(systemName: "checkmark.circle.fill")
                                        .foregroundStyle(.tint)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }

                Section("Settings") {
                    Picker("Connection Mode", selection: $controller.configuration.connectionMode) {
                        ForEach(ConnectionMode.allCases, id: \.self) { mode in
                            Text(mode.title).tag(mode)
                        }
                    }
                    Toggle("Auto Connect", isOn: $controller.configuration.autoConnect)
                    Toggle("IPv6", isOn: $controller.configuration.ipv6Enabled)
                    Toggle("Fake IP", isOn: $controller.configuration.fakeIPEnabled)
                    Toggle("Local DNS", isOn: $controller.configuration.localDNSEnabled)
                        .disabled(controller.configuration.connectionMode != .direct)
                    if controller.configuration.connectionMode != .direct {
                        Text("Rule / Global 模式固定使用 Xun DNS。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                Section("Actions") {
                    Button {
                        Task { await controller.saveConfiguration() }
                    } label: {
                        actionRow("Save Configuration")
                    }
                    .disabled(controller.isBusy)

                    Button {
                        Task { await controller.connect() }
                    } label: {
                        actionRow("Start Tunnel")
                    }
                    .disabled(controller.isBusy)

                    Button {
                        Task { await controller.disconnect() }
                    } label: {
                        actionRow("Stop Tunnel")
                    }
                    .disabled(controller.isBusy)
                }

                Section("Logs") {
                    TextEditor(text: .constant(controller.debugLogText))
                        .font(.footnote.monospaced())
                        .frame(minHeight: 180)
                        .scrollContentBackground(.hidden)
                        .disabled(true)

                    Button {
                        controller.copyDebugLog()
                    } label: {
                        actionRow("Copy Logs")
                    }

                    Button {
                        controller.clearDebugLog()
                    } label: {
                        actionRow("Clear Logs")
                    }
                }
            }
            .navigationTitle("XunTunnel")
            .task {
                await controller.bootstrap()
            }
        }
    }

    @ViewBuilder
    private func actionRow(_ title: String) -> some View {
        HStack {
            Text(title)
            Spacer()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
    }
}

#Preview {
    ContentView()
}
