import AppKit
import CFNetwork
import SwiftUI
import UniformTypeIdentifiers

struct Failure: LocalizedError {
    var message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

struct Exit: Codable, Identifiable {
    let name: String
    let node: String
    var id: String { name }
}

struct Status: Decodable {
    let profile, snapshot, mode, group: String
    let online, enabled, tun, pac, managed, active: Bool
    let paths, domains, bypass, managedBypass: [String]
    let groups: [Exit]

    static var systemExceptions: Set<String>? {
        guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any],
              settings[kCFNetworkProxiesHTTPEnable as String] as? Bool == true,
              settings[kCFNetworkProxiesHTTPSEnable as String] as? Bool == true,
              settings[kCFNetworkProxiesProxyAutoConfigEnable as String] as? Bool != true else { return nil }
        let entries = settings[kCFNetworkProxiesExceptionsList as String] as? [String] ?? []
        return Set(entries.map { $0.lowercased() })
    }

    var bypassActive: Bool {
        !bypass.isEmpty && online && enabled && !tun && !pac &&
            Self.systemExceptions?.isSuperset(of: bypass) == true
    }

    var applied: Bool {
        mode == "global" ? bypassActive : active && (bypass.isEmpty || bypassActive)
    }

    var systemBypass: Bool { !bypass.isEmpty }
}

struct Change: Encodable {
    let snapshot, group: String
    let paths, domains: [String]
    let restore, systemBypass: Bool
    let existing: Set<String>
}

enum Engine {
    static func run(_ action: String, _ input: Change? = nil) async throws -> Data {
        try await Task.detached {
            guard let script = Bundle.main.url(forResource: "Routes", withExtension: "rb") else {
                throw Failure("工具缺少规则组件，请重新安装。")
            }
            let task = Process()
            task.executableURL = URL(fileURLWithPath: "/usr/bin/ruby")
            task.arguments = ["--disable=gems", script.path, action]
            task.environment = ["HOME": NSHomeDirectory(), "LANG": "en_US.UTF-8", "PATH": "/usr/bin:/bin"]
            let output = Pipe()
            let request = Pipe()
            task.standardOutput = output
            task.standardError = FileHandle.nullDevice
            task.standardInput = request
            try task.run()
            if let input {
                try request.fileHandleForWriting.write(contentsOf: JSONEncoder().encode(input))
            }
            try request.fileHandleForWriting.close()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            guard task.terminationStatus == 0 else {
                let reason = try? JSONDecoder().decode([String: String].self, from: data)
                throw Failure(reason?["error"] ?? "检查失败。请确认系统 Ruby 可用，且 Clash Verge 已安装。")
            }
            return data
        }.value
    }

    static func status() async throws -> Status {
        try JSONDecoder().decode(Status.self, from: await run("status"))
    }
}

struct InstalledApp: Identifiable {
    let path, name, bundleID: String
    let exists: Bool
    var id: String { path }

    init(_ path: String) {
        self.path = path
        let file = URL(fileURLWithPath: path)
        let info = Bundle(url: file)
        let title = FileManager.default.displayName(atPath: path)
        name = title.hasSuffix(".app") ? String(title.dropLast(4)) : title
        bundleID = info?.bundleIdentifier ?? ""
        exists = FileManager.default.fileExists(atPath: path)
    }

    static func scan() -> Set<String> {
        var result = Set<String>()
        let base = ["/Applications", NSHomeDirectory() + "/Applications", "/System/Applications",
                    "/System/Library/CoreServices/Applications", "/System/Library/CoreServices/Finder.app"]
        for root in base {
            if root.hasSuffix(".app") {
                if FileManager.default.fileExists(atPath: root) { result.insert(root) }
                continue
            }
            guard let entries = FileManager.default.enumerator(
                at: URL(fileURLWithPath: root), includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsHiddenFiles, .skipsPackageDescendants]
            ) else { continue }
            for case let url as URL in entries {
                if url.pathExtension == "app" {
                    entries.skipDescendants()
                    if url.lastPathComponent != "直连清单.app" && url.lastPathComponent != "Clash Verge.app" {
                        result.insert(url.resolvingSymlinksInPath().path)
                    }
                } else if entries.level >= 3 {
                    entries.skipDescendants()
                }
            }
        }
        return result
    }
}

enum Page {
    case all, selected, websites
}

enum Website {
    static func normalize(_ input: String) throws -> String {
        var host = input.lowercased()
        let invalid = Failure("请输入域名、HTTP(S) 网址或域名通配符，不要填写 IP 或单独的 *。")
        if host.hasPrefix("https://") || host.hasPrefix("http://") {
            guard let url = URL(string: host), url.user == nil, url.password == nil,
                  let name = url.host, !name.contains("*") else { throw invalid }
            host = name
        } else if let slash = host.firstIndex(of: "/") {
            host = String(host[..<slash])
        }
        if host.hasSuffix(".") { host.removeLast() }
        let suffix = host.hasPrefix("+.")
        if suffix { host.removeFirst(2) }
        if suffix && host.contains(where: { "*?".contains($0) }) { throw invalid }
        if !host.utf8.allSatisfy({ $0 < 128 }) {
            guard !host.contains(where: { "/:@?#%\\".contains($0) }),
                  let ascii = URL(string: "https://" + host)?.host else { throw invalid }
            host = ascii
        }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard host.utf8.count <= 253, host.contains(where: { $0.isASCII && $0.isLetter }),
              labels.allSatisfy({ label in
                  (1...63).contains(label.count) && label.first != "-" && label.last != "-" &&
                  label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || "-_*?".contains($0)) }
              }) else { throw invalid }
        return (suffix ? "+." : "") + host
    }

    static func kind(_ pattern: String) -> String {
        if pattern.hasPrefix("+.") { return "含子域名" }
        if pattern.contains("*") || pattern.contains("?") { return "通配符" }
        return "精确匹配"
    }
}

@MainActor
final class Manager: ObservableObject {
    static let vergeID = "io.github.clash-verge-rev.clash-verge-rev"
    static let vergeURL = URL(fileURLWithPath: "/Applications/Clash Verge.app")
    @Published var info: Status?
    @Published var apps: [InstalledApp] = []
    @Published var picked = Set<String>()
    @Published var domains = [String]()
    @Published var systemBypass = false
    @Published var domainInput = "" {
        didSet { domainError = "" }
    }
    @Published var domainError = ""
    @Published var group = ""
    @Published var query = ""
    @Published var page: Page = .all
    @Published var busy = ""
    @Published var message = ""
    @Published var error = ""
    private var found = Set<String>()
    private var extras: Set<String> {
        get { Set(UserDefaults.standard.stringArray(forKey: "addedPaths") ?? []) }
        set { UserDefaults.standard.set(newValue.sorted(), forKey: "addedPaths") }
    }
    var changed: Bool {
        guard let info else { return false }
        return picked != Set(info.paths) || domains != info.domains || hasDraft || group != info.group ||
            systemBypass != info.systemBypass
    }
    var keepGlobal: Bool {
        guard let info, info.mode == "global" else { return false }
        return info.systemBypass || (systemBypass && (!domains.isEmpty || hasDraft))
    }
    var canApply: Bool {
        guard let info else { return false }
        if systemBypass && domains.isEmpty && !hasDraft && info.bypass.isEmpty { return false }
        return info.online && info.enabled && info.groups.contains { $0.name == group } &&
            (changed || !info.applied)
    }
    var showing: [InstalledApp] {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        return apps.filter { app in
            (page != .selected || picked.contains(app.path)) &&
            (term.isEmpty || app.name.localizedCaseInsensitiveContains(term) ||
                app.bundleID.localizedCaseInsensitiveContains(term) || app.path.localizedCaseInsensitiveContains(term))
        }
    }

    func rebuild() {
        apps = found.union(picked).union(extras).map(InstalledApp.init)
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    func update(_ status: Status) {
        info = status
        picked = Set(status.paths)
        domains = status.domains
        systemBypass = status.systemBypass
        domainInput = ""
        domainError = ""
        group = status.group
        rebuild()
    }

    var hasDraft: Bool { !domainInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    @discardableResult
    func addDomains() -> Bool {
        guard hasDraft else { return true }
        var additions = [String]()
        var known = Set(domains)
        for (index, line) in domainInput.components(separatedBy: .newlines).enumerated() {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            let items = trimmed.contains("://") ? [trimmed] : trimmed.components(separatedBy: CharacterSet(charactersIn: ",，"))
            for item in items {
                do {
                    let value = try Website.normalize(item.trimmingCharacters(in: .whitespaces))
                    if known.insert(value).inserted { additions.append(value) }
                } catch {
                    domainError = "第 \(index + 1) 行：" + error.localizedDescription
                    page = .websites
                    return false
                }
            }
        }
        domains.insert(contentsOf: additions, at: 0)
        domainInput = ""
        if additions.isEmpty { domainError = "这些域名已在清单中。" }
        message = ""
        return true
    }

    func refresh() async {
        guard busy.isEmpty else { return }
        busy = "正在读取应用和订阅…"
        defer { busy = "" }
        message = ""
        found = await Task.detached { InstalledApp.scan() }.value
        do {
            update(try await Engine.status())
        } catch {
            info = nil
            rebuild()
            self.error = error.localizedDescription
        }
    }

    func add() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.allowsMultipleSelection = true
        panel.prompt = "加入直连"
        guard panel.runModal() == .OK else { return }
        let selected = Set(panel.urls.map { $0.resolvingSymlinksInPath().path }.filter { $0.hasSuffix(".app") })
        guard !selected.isEmpty else { return }
        extras.formUnion(selected.subtracting(found))
        picked.formUnion(selected)
        query = ""
        page = .selected
        message = ""
        rebuild()
    }

    func select(_ path: String) {
        if picked.contains(path) { picked.remove(path) } else { picked.insert(path) }
        message = ""
    }

    func forget(_ path: String) {
        extras.remove(path)
        picked.remove(path)
        rebuild()
    }

    func openVerge() async throws {
        let config = NSWorkspace.OpenConfiguration()
        config.activates = false
        _ = try await NSWorkspace.shared.openApplication(at: Self.vergeURL, configuration: config)
    }

    func change(restore: Bool) async {
        guard let info, busy.isEmpty else { return }
        let sync = systemBypass && !domains.isEmpty && !restore
        let change = Change(snapshot: info.snapshot, group: group, paths: picked.sorted(), domains: domains,
                            restore: restore, systemBypass: sync, existing: Status.systemExceptions ?? [])
        let global = keepGlobal && !restore
        func verified(_ status: Status) -> Bool {
            guard status.online else { return false }
            let removed = Set(info.managedBypass).subtracting(status.managedBypass)
            if !removed.isEmpty && status.enabled && !status.pac &&
                Status.systemExceptions?.isDisjoint(with: removed) != true { return false }
            if restore { return !status.managed }
            if sync && !status.bypassActive { return false }
            return global ? status.mode == "global" : status.active
        }
        busy = "正在校验配置…"
        message = ""
        defer { busy = "" }
        var relaunch = false
        var committed = false
        do {
            _ = try await Engine.run("check", change)
            let running = NSRunningApplication.runningApplications(withBundleIdentifier: Self.vergeID)
            if let verge = running.first {
                guard running.count == 1, verge.bundleURL?.standardizedFileURL == Self.vergeURL.standardizedFileURL else {
                    throw Failure("检测到其他位置的 Clash Verge，请手动退出后重试。")
                }
                busy = "正在退出 Clash Verge…"
                guard verge.terminate() else { throw Failure("无法正常退出 Clash Verge，请检查是否有未保存的窗口。") }
                for _ in 0..<80 {
                    if verge.isTerminated { break }
                    try await Task.sleep(nanoseconds: 200_000_000)
                }
                guard verge.isTerminated else {
                    throw Failure("Clash Verge 未正常退出，未写入配置。请关闭轻量模式后重试。")
                }
                relaunch = true
            }
            busy = "正在保存当前订阅…"
            _ = try await Engine.run("commit", change)
            committed = true
            busy = "正在重启并核对规则…"
            if relaunch {
                try await openVerge()
                relaunch = false
            }
            var refreshed = try await Engine.status()
            if !running.isEmpty {
                for _ in 0..<26 {
                    if verified(refreshed) { break }
                    try await Task.sleep(nanoseconds: 500_000_000)
                    refreshed = try await Engine.status()
                }
            }
            update(refreshed)
            if !verified(refreshed) {
                self.error = sync || info.systemBypass
                    ? "配置已保存，但未确认系统代理例外或 Clash 模式生效。请检查系统代理、TUN 和 PAC，再刷新。"
                    : "已保存，但未确认规则生效。请检查 Clash 的规则模式、代理出口和扩展脚本。"
            } else if restore {
                message = "已恢复该订阅原有规则与模式。"
            } else if global {
                message = sync ? "已核对系统代理例外。全局模式下仅域名直连。" : "已撤销本订阅的系统代理例外，仍为全局模式。"
            } else {
                message = "规则已生效。请重新连接网站或重开应用。"
            }
        } catch {
            if relaunch { try? await openVerge() }
            self.error = (committed ? "配置已保存，请重新打开 Clash Verge 并刷新。\n" : "") + error.localizedDescription
        }
    }
}

private let teal = Color(red: 0.025, green: 0.56, blue: 0.51)
private let accent = Color(red: 0.13, green: 0.41, blue: 0.88)

struct RouteRow: View {
    let app: InstalledApp
    let selected: Bool
    let toggle: () -> Void

    var body: some View {
        Button(action: toggle) {
            HStack(spacing: 13) {
                Image(systemName: selected ? "checkmark.square.fill" : "square")
                    .font(.system(size: 18, weight: .medium))
                    .foregroundStyle(selected ? teal : Color.secondary.opacity(0.65))
                Image(nsImage: NSWorkspace.shared.icon(forFile: app.path))
                    .resizable().interpolation(.high).frame(width: 35, height: 35)
                VStack(alignment: .leading, spacing: 3) {
                    Text(app.name).font(.system(size: 14, weight: .medium)).lineLimit(1)
                    Text(app.path).font(.system(size: 11)).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 14)
                if !app.exists {
                    Text("未找到").foregroundStyle(.orange)
                } else {
                    Label(selected ? "直连" : "代理", systemImage: selected ? "arrow.up.right" : "globe")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(selected ? teal : Color.secondary)
                        .padding(.vertical, 4).padding(.horizontal, 9)
                        .background((selected ? teal : Color.secondary).opacity(0.095), in: Capsule())
                }
            }
            .padding(.horizontal, 14).frame(height: 59)
            .background(selected ? teal.opacity(0.075) : .clear, in: RoundedRectangle(cornerRadius: 10))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(app.path)
        .accessibilityLabel(app.name + (selected ? "，已选择直连" : "，使用代理"))
    }
}

struct WebsiteList: View {
    @ObservedObject var manager: Manager

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 8) {
                Toggle("全局模式也直连", isOn: $manager.systemBypass)
                    .toggleStyle(.switch).controlSize(.small)
                if manager.systemBypass {
                    Text(manager.info?.tun == true || manager.info?.pac == true
                         ? "请开启系统代理，并关闭 TUN 和 PAC，才能使用全局域名直连。"
                         : "同步到系统代理例外。所有订阅及遵循系统代理的应用都会直连这些域名。")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Text("每行一个域名或网址。网址只取域名，路径和参数不会保存。")
                    .foregroundStyle(.secondary)
                HStack(alignment: .bottom, spacing: 12) {
                    TextEditor(text: $manager.domainInput)
                        .font(.system(.body, design: .monospaced))
                        .disableAutocorrection(true)
                        .scrollContentBackground(.hidden)
                        .frame(height: 58)
                        .padding(7)
                        .background(Color.secondary.opacity(0.065), in: RoundedRectangle(cornerRadius: 9))
                        .overlay(alignment: .topLeading) {
                            if manager.domainInput.isEmpty {
                                Text("例如  +.example.com").foregroundStyle(.secondary)
                                    .padding(.horizontal, 12).padding(.top, 8).allowsHitTesting(false)
                            }
                        }
                        .accessibilityLabel("直连域名，每行一个")
                    Button { manager.addDomains() } label: { Label("添加域名", systemImage: "plus") }
                        .controlSize(.large).disabled(!manager.hasDraft)
                }
                if !manager.domainError.isEmpty {
                    Text(manager.domainError).font(.callout).foregroundStyle(.orange)
                }
                Text(verbatim: "example.com  仅此域名     ·     *.example.com  仅子域名     ·     +.example.com  两者都含")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Text(verbatim: manager.systemBypass ? "全局直连仅支持上面三种写法。" : "* 匹配任意长度（可跨层级），? 匹配单个字符，例如 api?.example.com。")
                    .font(.callout).foregroundStyle(.secondary)
            }.padding(.horizontal, 24)
            Divider()
            if manager.domains.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "globe").font(.system(size: 30)).foregroundStyle(teal)
                    Text("还没有直连域名").font(.headline)
                    Text("添加域名后，点击「应用更改」保存。").foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(manager.domains, id: \.self) { pattern in
                            HStack(spacing: 12) {
                                Image(systemName: "globe").foregroundStyle(teal)
                                Text(pattern).font(.system(.body, design: .monospaced))
                                    .lineLimit(1).truncationMode(.middle).help(pattern).textSelection(.enabled)
                                Spacer()
                                Text(Website.kind(pattern)).font(.callout).foregroundStyle(teal)
                                    .padding(.horizontal, 9).padding(.vertical, 4)
                                    .background(teal.opacity(0.09), in: Capsule())
                                Button {
                                    manager.domains.removeAll { $0 == pattern }
                                    manager.message = ""
                                    manager.domainError = ""
                                } label: { Image(systemName: "trash").foregroundStyle(.secondary) }
                                    .buttonStyle(.plain).help("移除 " + pattern)
                                    .accessibilityLabel("移除 " + pattern)
                            }.frame(height: 45)
                            Divider()
                        }
                    }.padding(.horizontal, 24)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }
}

struct Panel: View {
    @ObservedObject var manager: Manager
    @State private var action: Action?
    enum Action: String, Identifiable {
        case save, restore, reload
        var id: String { rawValue }
    }

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 222)
            Divider()
            VStack(spacing: 0) {
                controls
                if manager.page == .websites {
                    WebsiteList(manager: manager)
                } else {
                    Divider()
                    appList
                }
                Divider()
                footer
            }
            .background(Color(nsColor: .controlBackgroundColor))
        }
        .frame(minWidth: 820, minHeight: 555)
        .disabled(!manager.busy.isEmpty)
        .overlay {
            if !manager.busy.isEmpty {
                ZStack {
                    Color.black.opacity(0.08)
                    HStack(spacing: 12) {
                        ProgressView().controlSize(.small)
                        Text(manager.busy)
                    }
                    .padding(22)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
                    .shadow(color: .black.opacity(0.1), radius: 16)
                }
            }
        }
        .tint(accent)
        .alert(item: $action) { pending in
            if pending == .reload {
                return Alert(title: Text("放弃还没应用的更改？"), message: Text("重新读取当前订阅和应用列表。"),
                    primaryButton: .destructive(Text("刷新")) { Task { await manager.refresh() } },
                    secondaryButton: .cancel(Text("取消")))
            }
            let restore = pending == .restore
            let title = restore ? "恢复原配置？" : manager.keepGlobal ? "保留全局模式并应用？" : "切换到规则模式并应用？"
            var summary = restore ? "还原该订阅原有规则和运行模式。" : manager.keepGlobal
                ? "全局模式下仅域名例外生效。应用清单和默认代理组仅在规则模式下生效。"
                : "规则模式下，\(manager.picked.count) 个应用、\(manager.domains.count) 条域名规则直连，其他受管连接走 \(manager.group)。前置规则将优先于原有分流与拦截规则。"
            if !restore && manager.systemBypass && !manager.domains.isEmpty {
                summary += "\n\n将 \(manager.domains.count) 条域名规则同步到系统代理例外。所有订阅及遵循系统代理的应用都会受影响。"
            } else if manager.info?.systemBypass == true {
                summary += "\n\n撤销本订阅添加的系统代理例外，保留原有例外和其他订阅仍在用的域名。"
            }
            return Alert(title: Text(title),
                message: Text(summary + "\n\nClash Verge 将正常退出并重新打开，期间网络可能短暂中断或直连。"),
                primaryButton: .default(Text(restore ? "恢复并重启" : "应用并重启")) {
                    Task { await manager.change(restore: restore) }
                }, secondaryButton: .cancel(Text("取消")))
        }
        .alert("直连清单", isPresented: Binding(get: { !manager.error.isEmpty }, set: { if !$0 { manager.error = "" } })) {
            Button("好") { manager.error = "" }
        } message: { Text(manager.error) }
    }

    func scope(_ title: String, _ icon: String, _ page: Page, _ count: Int) -> some View {
        Button {
            manager.page = page
            manager.query = ""
        } label: {
            HStack(spacing: 10) {
                Image(systemName: icon).frame(width: 18).foregroundStyle(page == .all ? accent : teal)
                Text(title).fontWeight(.medium)
                Spacer()
                Text("\(count)").font(.callout.monospacedDigit()).foregroundStyle(.secondary)
            }
            .padding(.horizontal, 12).frame(height: 36)
            .background(manager.page == page ? Color.primary.opacity(0.085) : .clear, in: RoundedRectangle(cornerRadius: 9))
            .contentShape(Rectangle())
        }.buttonStyle(.plain)
    }

    var sidebar: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 10) {
                Image(nsImage: NSApplication.shared.applicationIconImage)
                    .resizable().frame(width: 48, height: 48)
                VStack(alignment: .leading, spacing: 2) {
                    Text("直连清单").font(.system(size: 18, weight: .semibold))
                    Text("Clash Verge").foregroundStyle(.secondary).font(.callout)
                }
            }.padding(.bottom, 21)
            scope("全部应用", "square.grid.2x2.fill", .all, manager.apps.count)
            scope("已选直连", "checkmark.circle.fill", .selected, manager.picked.count)
            scope("域名直连", "globe", .websites, manager.domains.count)
            Divider().padding(.vertical, 12)
            Group {
                Text("当前订阅").font(.caption).foregroundStyle(.secondary)
                Text(manager.info?.profile ?? "未连接").fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                HStack(spacing: 6) {
                    Circle().fill(manager.info?.online == true ? teal : Color.secondary).frame(width: 7, height: 7)
                    Text(connection).font(.callout).foregroundStyle(.secondary)
                }
                Text("默认代理组").font(.caption).foregroundStyle(.secondary).padding(.top, 18)
                Picker("默认代理组", selection: $manager.group) {
                    let exits = manager.info?.groups ?? []
                    if !exits.contains(where: { $0.name == manager.group }) {
                        Text(manager.group.isEmpty ? "暂无出口" : manager.group + "（不可用）").tag(manager.group)
                    }
                    ForEach(exits) { exit in Text(exit.name).tag(exit.name) }
                }.labelsHidden().frame(maxWidth: .infinity, alignment: .leading)
                if let exit = manager.info?.groups.first(where: { $0.name == manager.group }) {
                    Text(exit.node).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                        .truncationMode(.middle).help(exit.node)
                }
                if manager.info?.tun == false {
                    Text("不使用系统代理的软件不会被接管。")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 8)
                }
            }.padding(.horizontal, 7)
            Spacer()
            Button {
                NSWorkspace.shared.open(Manager.vergeURL)
            } label: { Label("打开 Clash Verge", systemImage: "arrow.up.forward.app") }
            .buttonStyle(.plain).padding(7)
            Button { action = .restore } label: { Label("恢复原配置", systemImage: "arrow.uturn.backward") }
                .buttonStyle(.plain).padding(7).disabled(manager.info?.managed != true)
            if manager.info?.managed == true {
                Button {
                    NSWorkspace.shared.open(URL(fileURLWithPath: NSHomeDirectory() + "/Library/Application Support/ClashDirect"))
                } label: { Label("打开备份目录", systemImage: "folder") }
                .buttonStyle(.plain).padding(7)
            }
        }
        .padding(.horizontal, 15).padding(.vertical, 21)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    var connection: String {
        guard let info = manager.info, info.online else { return "Clash 未运行" }
        let mode = ["global": "全局模式", "rule": "规则模式", "direct": "直连模式"][info.mode] ?? info.mode
        return mode + " · " + (info.tun ? "TUN" : info.enabled ? "系统代理" : "代理未开启")
    }

    var controls: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(manager.page == .websites ? "域名直连" : manager.page == .selected ? "已选直连" : "应用分流")
                    .font(.system(size: 23, weight: .bold))
                Spacer()
                Button {
                    if manager.changed { action = .reload } else { Task { await manager.refresh() } }
                } label: { Image(systemName: "arrow.clockwise") }
                .help("重新扫描应用和当前订阅").keyboardShortcut("r")
                if manager.page != .websites {
                    Button(action: manager.add) { Label("添加应用", systemImage: "plus") }
                }
            }
            if manager.page != .websites {
                Text(manager.keepGlobal ? "当前保持全局模式，按应用直连需在 Clash 中切换到规则模式。" : "规则模式下，勾选的应用和匹配的域名直连，其余受管连接走默认代理组。")
                    .foregroundStyle(.secondary)
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                    TextField("搜索名称、路径或应用 ID", text: $manager.query).textFieldStyle(.plain)
                    if !manager.query.isEmpty {
                        Button { manager.query = "" } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary) }
                            .buttonStyle(.plain)
                    }
                }.padding(.horizontal, 11).frame(height: 33)
                .background(Color.secondary.opacity(0.095), in: RoundedRectangle(cornerRadius: 9)).padding(.top, 4)
            }
        }.padding(.horizontal, 24).padding(.vertical, 20)
    }

    var appList: some View {
        let visible = manager.showing
        return ScrollView {
            LazyVStack(spacing: 2) {
                ForEach(visible) { app in
                    RouteRow(app: app, selected: manager.picked.contains(app.path)) { manager.select(app.path) }
                        .contextMenu {
                            Button("在访达中显示") {
                                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: app.path)])
                            }.disabled(!app.exists)
                            if !app.exists {
                                Button("从清单中移除") { manager.forget(app.path) }
                            }
                        }
                }
            }.padding(.horizontal, 10).padding(.vertical, 8)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .overlay {
            if visible.isEmpty && manager.busy.isEmpty {
                VStack(spacing: 12) {
                    Image(systemName: "square.dashed").font(.largeTitle).foregroundStyle(.secondary)
                    Text(manager.query.isEmpty ? "还没有选择直连应用" : "没有匹配的应用").font(.headline)
                    Button("返回全部应用") { manager.page = .all; manager.query = "" }
                }
            }
        }
    }

    var hint: String {
        guard let info = manager.info, info.online else { return "请启动 Clash Verge，再点刷新。" }
        if !info.enabled { return "请先开启系统代理或 TUN，再刷新。" }
        if !info.groups.contains(where: { $0.name == manager.group }) { return "请先选择一个可用的代理组。" }
        if manager.hasDraft { return "应用更改时将同时添加输入框中的域名" }
        if manager.systemBypass && manager.domains.isEmpty && info.bypass.isEmpty { return "请先添加直连域名。" }
        if manager.changed { return "有尚未应用的更改" }
        if !manager.message.isEmpty { return manager.message }
        if info.systemBypass && !info.bypassActive { return "未检测到系统代理例外，请检查系统代理、TUN 和 PAC。" }
        if info.mode == "global" {
            return info.bypassActive ? "系统代理例外已生效，全局模式下仅域名直连。" : "要保留全局模式，请在「域名直连」开启「全局模式也直连」。"
        }
        if info.active { return "已核对当前运行中的规则" }
        if info.managed { return "规则未生效，请检查出口或重新应用。" }
        return "尚未启用 · 确认后才会修改当前订阅"
    }

    var footer: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(manager.keepGlobal ? "全局模式 · \(manager.domains.count) 条域名规则" :
                    "直连：\(manager.picked.count) 个应用 · \(manager.domains.count) 条域名规则").fontWeight(.semibold)
                Text(hint).font(.callout).foregroundStyle(.secondary).lineLimit(2)
            }
            Spacer()
            Button("应用更改") {
                if manager.addDomains() { action = .save }
            }.buttonStyle(.borderedProminent)
                .controlSize(.large).disabled(!manager.canApply).keyboardShortcut(.return, modifiers: .command)
        }.padding(.horizontal, 24).frame(height: 78)
    }
}

@MainActor
final class Delegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let manager = Manager()
    var window: NSWindow!

    func applicationDidFinishLaunching(_ notification: Notification) {
        let menu = NSMenu()
        let main = menu.addItem(withTitle: "直连清单", action: nil, keyEquivalent: "")
        main.submenu = NSMenu()
        main.submenu?.addItem(withTitle: "退出直连清单", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        let edit = menu.addItem(withTitle: "编辑", action: nil, keyEquivalent: "")
        edit.submenu = NSMenu(title: "编辑")
        for (title, shortcut, selector) in [("剪切", "x", "cut:"), ("复制", "c", "copy:"), ("粘贴", "v", "paste:"), ("全选", "a", "selectAll:")] {
            edit.submenu?.addItem(withTitle: title, action: NSSelectorFromString(selector), keyEquivalent: shortcut)
        }
        NSApp.mainMenu = menu
        let content = NSHostingView(rootView: Panel(manager: manager))
        content.sizingOptions = [.minSize]
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 920, height: 680),
                          styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        window.delegate = self
        window.isReleasedWhenClosed = false
        window.title = "直连清单"
        window.contentView = content
        window.contentMinSize = NSSize(width: 820, height: 555)
        window.center()
        window.setFrameAutosaveName("Main")
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        Task { await manager.refresh() }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        manager.busy.isEmpty
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        manager.busy.isEmpty ? .terminateNow : .terminateCancel
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
struct Direct {
    @MainActor static func main() {
        let app = NSApplication.shared
        let delegate = Delegate()
        app.setActivationPolicy(.regular)
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }
}
