import AppKit
import WebKit
import Foundation

let authDriverProtocolV1 = "wave-tun-auth-provider/v1"
let maxProtocolPayloadBytes = 256 * 1024

// MARK: - Protocol v1 & Selector Configuration

struct SelectorConfig {
    let username: [String]
    let password: [String]
    let otp: [String]
    let submit: [String]

    static let defaultUsername = [
        "#username",
        "input[name=\"username\"]",
        "input[type=\"email\"]",
        "input[autocomplete=\"username\"]",
    ]
    static let defaultPassword = [
        "#password",
        "input[name=\"password\"]",
        "input[type=\"password\"]",
        "input[autocomplete=\"current-password\"]",
    ]
    static let defaultOTP = [
        "input[name=\"otp\"]",
        "input[name=\"totp\"]",
        "input[id=\"otp\"]",
        "input[autocomplete=\"one-time-code\"]",
        "input[type=\"tel\"]",
        "input[type=\"number\"]",
    ]
    static let defaultSubmit = [
        "button[type=\"submit\"]",
        "input[type=\"submit\"]",
        "button[name=\"login\"]",
        ".button",
    ]

    static let defaults = SelectorConfig(
        username: defaultUsername,
        password: defaultPassword,
        otp: defaultOTP,
        submit: defaultSubmit
    )

    static func fromDriverConfig(_ driverConfig: [String: Any]?) -> SelectorConfig {
        guard let raw = driverConfig?["selectors"] as? [String: Any] else {
            return .defaults
        }
        func merge(_ key: String, defaults: [String]) -> [String] {
            var custom: [String] = []
            if let s = raw[key] as? String {
                let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
                if !t.isEmpty { custom.append(t) }
            } else if let arr = raw[key] as? [Any] {
                for item in arr {
                    if let s = item as? String {
                        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !t.isEmpty { custom.append(t) }
                    }
                }
            }
            return custom + defaults
        }
        return SelectorConfig(
            username: merge("username", defaults: defaultUsername),
            password: merge("password", defaults: defaultPassword),
            otp: merge("otp", defaults: defaultOTP),
            submit: merge("submit", defaults: defaultSubmit)
        )
    }
}

struct PresetCookie: Decodable {
    let name: String
    let value: String
    let domain: String
    let path: String?
}

// MARK: - CLI & Protocol Stdin Parsing

struct AuthRequest {
    let protocolMode: Bool
    let mode: String // "sso_browser" or "full_session"
    let url: String?
    let server: String?
    let timeout: TimeInterval
    let username: String?
    let password: String?
    let totpSecret: String?
    let manualOTPStdin: Bool
    let webViewUserAgent: String?
    let mimicry: SAMLClientMimicry
    let presetCookies: [PresetCookie]
    let selectors: SelectorConfig

    var hasCredentials: Bool {
        username != nil && password != nil
    }

    var hasTOTP: Bool {
        totpSecret != nil
    }
}

private var isProtocolMode = false

func parseRequest() -> AuthRequest? {
    let args = CommandLine.arguments
    var protocolStdin = false
    var url: String?
    var server: String?
    var timeout: TimeInterval = 300
    var username: String?
    var password: String?
    var totpSecret: String?
    var manualOTPStdin = false

    var i = 1
    while i < args.count {
        switch args[i] {
        case "--protocol-stdin":
            protocolStdin = true
        case "--url":
            i += 1
            guard i < args.count else { printError("--url requires a value"); return nil }
            url = args[i]
        case "--server":
            i += 1
            guard i < args.count else { printError("--server requires a value"); return nil }
            server = args[i]
        case "--timeout":
            i += 1
            guard i < args.count, let t = TimeInterval(args[i]) else {
                printError("--timeout requires a numeric value (seconds)"); return nil
            }
            timeout = t
        case "--username":
            i += 1
            guard i < args.count else { printError("--username requires a value"); return nil }
            username = args[i]
        case "--password":
            i += 1
            guard i < args.count else { printError("--password requires a value"); return nil }
            password = args[i]
        case "--totp-secret":
            i += 1
            guard i < args.count else { printError("--totp-secret requires a value"); return nil }
            totpSecret = args[i]
        case "--manual-otp-stdin":
            manualOTPStdin = true
        case "--help", "-h":
            printUsage(); exit(0)
        case "--version":
            print("vpn-auth 0.3.0"); exit(0)
        default:
            printError("unknown flag: \(args[i])"); return nil
        }
        i += 1
    }

    if protocolStdin {
        isProtocolMode = true
        return parseProtocolStdinRequest(timeoutOverride: timeout)
    }

    if url == nil && server == nil {
        printError("either --protocol-stdin, --url, or --server is required")
        return nil
    }
    let envCookies = loadEnvPresetCookies()
    let mode = server != nil ? "full_session" : "sso_browser"
    return AuthRequest(
        protocolMode: false,
        mode: mode,
        url: url,
        server: server,
        timeout: timeout,
        username: username,
        password: password,
        totpSecret: totpSecret,
        manualOTPStdin: manualOTPStdin,
        webViewUserAgent: nil,
        mimicry: .defaultMimicry,
        presetCookies: envCookies,
        selectors: .defaults
    )
}

func parseProtocolStdinRequest(timeoutOverride: TimeInterval) -> AuthRequest {
    let rawData = readBoundedStdin(maxBytes: maxProtocolPayloadBytes + 1)
    if rawData.count > maxProtocolPayloadBytes {
        outputError("request exceeds \(maxProtocolPayloadBytes) bytes", code: "AUTH_DRIVER_INVALID_REQUEST")
    }
    guard !rawData.isEmpty else {
        outputError("empty stdin request", code: "AUTH_DRIVER_INVALID_REQUEST")
    }
    guard let obj = try? JSONSerialization.jsonObject(with: rawData) as? [String: Any] else {
        outputError("stdin must be a single JSON object", code: "AUTH_DRIVER_INVALID_REQUEST")
    }
    let proto = (obj["protocol"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    guard proto == authDriverProtocolV1 else {
        outputError("unsupported protocol \"\(proto)\" (want \"\(authDriverProtocolV1)\")", code: "AUTH_DRIVER_UNSUPPORTED_PROTOCOL")
    }

    let mode = ((obj["mode"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 } ?? "sso_browser"
    guard mode == "sso_browser" || mode == "full_session" else {
        outputError("unsupported mode \"\(mode)\"", code: "AUTH_DRIVER_INVALID_REQUEST")
    }

    let serverURL = nonEmptyString(obj["server_url"])
    let ssoLoginURL = nonEmptyString(obj["sso_login_url"])

    if mode == "sso_browser" && ssoLoginURL == nil {
        outputError("sso_login_url is required in sso_browser mode", code: "AUTH_DRIVER_INVALID_REQUEST")
    }
    if mode == "full_session" && serverURL == nil {
        outputError("server_url is required in full_session mode", code: "AUTH_DRIVER_INVALID_REQUEST")
    }

    let creds = obj["credentials"] as? [String: Any] ?? [:]
    let username = nonEmptyString(creds["username"])
    let password = nonEmptyString(creds["password"])
    let totpSecret = nonEmptyString(creds["totp_secret"])
    let manualOTPStdin = (creds["manual_otp_stdin"] as? Bool) ?? false

    let mimicDict = obj["client_mimicry"] as? [String: Any] ?? [:]
    let rawUA = nonEmptyString(mimicDict["user_agent"])
    let rawVersion = nonEmptyString(mimicDict["version"])
    let rawOS = nonEmptyString(mimicDict["os"])
    let rawDeviceID = nonEmptyString(mimicDict["device_id"])
    let rawAuthMethods = mimicDict["auth_methods"] as? [String]
    let rawHeaders = mimicDict["http_headers"] as? [String: String]
    let mimicry = SAMLClientMimicry(
        userAgent: rawUA,
        version: rawVersion,
        os: rawOS,
        deviceID: rawDeviceID,
        authMethods: rawAuthMethods,
        httpHeaders: rawHeaders
    )

    var cookies: [PresetCookie] = []
    if let rawCookies = obj["preset_cookies"],
       let cookieData = try? JSONSerialization.data(withJSONObject: rawCookies),
       let decoded = try? JSONDecoder().decode([PresetCookie].self, from: cookieData) {
        cookies = decoded
    }

    let driverConfig = obj["driver_config"] as? [String: Any]
    let selectors = SelectorConfig.fromDriverConfig(driverConfig)

    return AuthRequest(
        protocolMode: true,
        mode: mode,
        url: ssoLoginURL,
        server: mode == "full_session" ? serverURL : nil,
        timeout: timeoutOverride,
        username: username,
        password: password,
        totpSecret: totpSecret,
        manualOTPStdin: manualOTPStdin,
        webViewUserAgent: rawUA,
        mimicry: mimicry,
        presetCookies: cookies,
        selectors: selectors
    )
}

func readBoundedStdin(maxBytes: Int) -> Data {
    var result = Data()
    let handle = FileHandle.standardInput
    while result.count < maxBytes {
        let chunk = handle.readData(ofLength: min(16384, maxBytes - result.count))
        if chunk.isEmpty { break }
        result.append(chunk)
    }
    return result
}

func nonEmptyString(_ raw: Any?) -> String? {
    guard let s = raw as? String else { return nil }
    let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? nil : trimmed
}

func printUsage() {
    let usage = """
    vpn-auth — SAML VPN authentication via native WebView (wave-tun-auth-provider/v1)

    Usage:
      vpn-auth --protocol-stdin                 Read wave-tun-auth-provider/v1 JSON on stdin (recommended)
      vpn-auth --server <host/path> [options]   Standalone manual debug (full flow)
      vpn-auth --url <auth-url> [options]       Standalone manual debug (SAML URL only)

    Options:
      --protocol-stdin   Speak wave-tun-auth-provider/v1 over stdin/stdout (zero secrets in argv)
      --server           VPN server host/path (standalone debug)
      --url              Direct SAML authentication URL (standalone debug)
      --username         Auto-fill username (standalone debug)
      --password         Auto-fill password (standalone debug)
      --totp-secret      Base32 TOTP secret (standalone debug)
      --manual-otp-stdin Read manual OTP from stdin (standalone debug)
      --timeout          Authentication timeout in seconds (default: 300)
      --version          Print version
      --help             Show this help
    """
    FileHandle.standardError.write(Data((usage + "\n").utf8))
}

func printError(_ message: String) {
    FileHandle.standardError.write(Data("error: \(message)\n".utf8))
}

func printInfo(_ message: String) {
    FileHandle.standardError.write(Data("info: \(message)\n".utf8))
}

func outputJSON(_ dict: [String: Any]) {
    guard let data = try? JSONSerialization.data(withJSONObject: dict),
          let str = String(data: data, encoding: .utf8) else {
        printError("failed to serialize JSON output")
        exit(1)
    }
    print(str)
    fflush(stdout)
}

func outputError(_ message: String, code: String = "AUTH_DRIVER_FAILED") -> Never {
    let dict: [String: Any]
    if isProtocolMode {
        dict = [
            "protocol": authDriverProtocolV1,
            "ok": false,
            "error_code": code,
            "error": message,
        ]
    } else {
        dict = ["error": message]
    }
    if let data = try? JSONSerialization.data(withJSONObject: dict),
       let str = String(data: data, encoding: .utf8) {
        print(str)
        fflush(stdout)
    }
    exit(1)
}

func sanitizeLogURL(_ value: String) -> String {
    guard let url = URL(string: value) else {
        return String(value.prefix(240))
    }
    if url.scheme == "about" {
        return value
    }
    guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
        return String(value.prefix(240))
    }
    components.user = nil
    components.password = nil
    components.query = nil
    components.fragment = nil
    return String((components.string ?? value).prefix(240))
}

func sanitizedWebViewURL(_ webView: WKWebView) -> String {
    guard let value = webView.url?.absoluteString else {
        return "(none)"
    }
    return sanitizeLogURL(value)
}

func navigationFailureSummary(_ error: Error) -> String {
    let nsError = error as NSError
    var parts = [
        "domain=\(nsError.domain)",
        "code=\(nsError.code)",
        "description=\(nsError.localizedDescription)",
    ]
    if let failingURL = nsError.userInfo[NSURLErrorFailingURLErrorKey] as? URL {
        parts.append("failingURL=\(sanitizeLogURL(failingURL.absoluteString))")
    } else if let failingURL = nsError.userInfo[NSURLErrorFailingURLStringErrorKey] as? String {
        parts.append("failingURL=\(sanitizeLogURL(failingURL))")
    }
    return parts.joined(separator: " ")
}

func loadEnvPresetCookies() -> [PresetCookie] {
    guard let raw = ProcessInfo.processInfo.environment["VPN_AUTH_PRESET_COOKIES_JSON"],
          let data = raw.data(using: .utf8),
          let cookies = try? JSONDecoder().decode([PresetCookie].self, from: data) else {
        return []
    }
    return cookies
}

func installPresetCookies(_ cookies: [PresetCookie], into store: WKHTTPCookieStore, completion: @escaping () -> Void) {
    guard !cookies.isEmpty else {
        completion()
        return
    }
    printInfo("preloading cookies: \(cookies.map { $0.name }.joined(separator: ", "))")

    func install(_ index: Int) {
        if index >= cookies.count {
            completion()
            return
        }
        let cookie = cookies[index]
        let properties: [HTTPCookiePropertyKey: Any] = [
            .name: cookie.name,
            .value: cookie.value,
            .domain: cookie.domain,
            .path: cookie.path ?? "/",
            .secure: true,
        ]
        guard let httpCookie = HTTPCookie(properties: properties) else {
            install(index + 1)
            return
        }
        store.setCookie(httpCookie) {
            install(index + 1)
        }
    }

    install(0)
}

// MARK: - TOTP Generation (via totp-cli)

func generateTOTP(secret: String) -> String? {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    process.arguments = ["totp-cli", "instant"]
    process.environment = ProcessInfo.processInfo.environment.merging(
        ["TOTP_TOKEN": secret], uniquingKeysWith: { _, new in new }
    )

    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = FileHandle.nullDevice

    do {
        try process.run()
        process.waitUntilExit()
    } catch {
        printError("failed to run totp-cli: \(error)")
        return nil
    }

    guard process.terminationStatus == 0 else {
        printError("totp-cli exited with status \(process.terminationStatus)")
        return nil
    }

    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    return String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
}

// MARK: - Safe JSON-Encoded JS Injection

func jsJSON(_ value: Any) -> String {
    guard let data = try? JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed]),
          let str = String(data: data, encoding: .utf8) else {
        return "null"
    }
    return str
}

func loginFormScript(username: String, password: String, selectors: SelectorConfig) -> String {
    let userSels = jsJSON(selectors.username)
    let passSels = jsJSON(selectors.password)
    let submitSels = jsJSON(selectors.submit)
    let userVal = jsJSON(username)
    let passVal = jsJSON(password)
    return """
    (function() {
        var userSelectors = \(userSels);
        var passSelectors = \(passSels);
        var submitSelectors = \(submitSels);
        function findFirst(root, list) {
            for (var i = 0; i < list.length; i++) {
                try {
                    var el = root.querySelector(list[i]);
                    if (el) return el;
                } catch (_) {}
            }
            return null;
        }
        function setNativeValue(el, value) {
            var proto = Object.getPrototypeOf(el);
            var setter = Object.getOwnPropertyDescriptor(proto, 'value') ||
                         Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
            if (setter && setter.set) {
                setter.set.call(el, value);
            } else {
                el.value = value;
            }
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
        }
        function fillAndSubmit() {
            var userInput = findFirst(document, userSelectors);
            var passInput = findFirst(document, passSelectors);
            if (!passInput) return false;
            if (userInput) {
                setNativeValue(userInput, \(userVal));
            }
            setNativeValue(passInput, \(passVal));
            setTimeout(function() {
                var form = passInput.closest('form') || document.querySelector('form');
                if (form) {
                    var submitBtn = findFirst(form, submitSelectors) || findFirst(document, submitSelectors);
                    if (submitBtn) {
                        submitBtn.click();
                    } else {
                        form.submit();
                    }
                }
            }, 300);
            return true;
        }
        if (!fillAndSubmit()) {
            var attempts = 0;
            var interval = setInterval(function() {
                attempts++;
                if (fillAndSubmit() || attempts > 20) {
                    clearInterval(interval);
                }
            }, 500);
        }
    })();
    """
}

func usernameOnlyFormScript(username: String, selectors: SelectorConfig) -> String {
    let userSels = jsJSON(selectors.username)
    let submitSels = jsJSON(selectors.submit)
    let userVal = jsJSON(username)
    return """
    (function() {
        var userSelectors = \(userSels);
        var submitSelectors = \(submitSels);
        function findFirst(root, list) {
            for (var i = 0; i < list.length; i++) {
                try {
                    var el = root.querySelector(list[i]);
                    if (el) return el;
                } catch (_) {}
            }
            return null;
        }
        function setNativeValue(el, value) {
            var proto = Object.getPrototypeOf(el);
            var setter = Object.getOwnPropertyDescriptor(proto, 'value') ||
                         Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
            if (setter && setter.set) {
                setter.set.call(el, value);
            } else {
                el.value = value;
            }
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
        }
        function fillAndSubmit() {
            var userInput = findFirst(document, userSelectors);
            if (!userInput) return false;
            setNativeValue(userInput, \(userVal));
            setTimeout(function() {
                var form = userInput.closest('form') || document.querySelector('form');
                if (form) {
                    var submitBtn = findFirst(form, submitSelectors) || findFirst(document, submitSelectors);
                    if (submitBtn) {
                        submitBtn.click();
                    } else {
                        form.submit();
                    }
                }
            }, 300);
            return true;
        }
        if (!fillAndSubmit()) {
            var attempts = 0;
            var interval = setInterval(function() {
                attempts++;
                if (fillAndSubmit() || attempts > 20) {
                    clearInterval(interval);
                }
            }, 500);
        }
    })();
    """
}

func otpFormScript(code: String, selectors: SelectorConfig) -> String {
    let otpSels = jsJSON(selectors.otp)
    let submitSels = jsJSON(selectors.submit)
    let codeVal = jsJSON(code)
    return """
    (function() {
        var otpSelectors = \(otpSels);
        var submitSelectors = \(submitSels);
        function findFirst(root, list) {
            for (var i = 0; i < list.length; i++) {
                try {
                    var el = root.querySelector(list[i]);
                    if (el) return el;
                } catch (_) {}
            }
            return null;
        }
        function fillAndSubmit() {
            var otpInput = findFirst(document, otpSelectors);
            if (!otpInput) return false;
            var proto = Object.getPrototypeOf(otpInput);
            var setter = Object.getOwnPropertyDescriptor(proto, 'value') ||
                         Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
            if (setter && setter.set) {
                setter.set.call(otpInput, \(codeVal));
            } else {
                otpInput.value = \(codeVal);
            }
            otpInput.dispatchEvent(new Event('input', { bubbles: true }));
            otpInput.dispatchEvent(new Event('change', { bubbles: true }));
            setTimeout(function() {
                var form = otpInput.closest('form') || document.querySelector('form');
                if (form) {
                    var submitBtn = findFirst(form, submitSelectors) || findFirst(document, submitSelectors);
                    if (submitBtn) {
                        submitBtn.click();
                    } else {
                        form.submit();
                    }
                }
            }, 300);
            return true;
        }
        if (!fillAndSubmit()) {
            var attempts = 0;
            var interval = setInterval(function() {
                attempts++;
                if (fillAndSubmit() || attempts > 20) {
                    clearInterval(interval);
                }
            }, 500);
        }
    })();
    """
}

func pageDetectionScript(selectors: SelectorConfig) -> String {
    let userSels = jsJSON(selectors.username)
    let passSels = jsJSON(selectors.password)
    let otpSels = jsJSON(selectors.otp.filter { !$0.contains("type=\"tel\"") && !$0.contains("type=\"number\"") })
    let submitSels = jsJSON(selectors.submit)
    return """
    (function() {
        function findFirst(list) {
            for (var i = 0; i < list.length; i++) {
                try {
                    var el = document.querySelector(list[i]);
                    if (el) return el;
                } catch (_) {}
            }
            return null;
        }
        if (findFirst(\(passSels))) return 'login';
        if (findFirst(\(otpSels))) return 'otp';
        var userInput = findFirst(\(userSels));
        var hasSubmit = !!(document.querySelector('form') || findFirst(\(submitSels)));
        if (userInput && hasSubmit) return 'username_only';
        return 'unknown';
    })();
    """
}

func unknownPageSnapshotScript() -> String {
    return """
    (function() {
        function sanitizeURL(value) {
            try {
                var url = new URL(value, window.location.href);
                if (url.protocol === 'about:' || url.origin === 'null') {
                    return url.href;
                }
                return url.origin + url.pathname;
            } catch (_) {
                return value || '';
            }
        }
        function truncate(value, limit) {
            value = value || '';
            return value.length > limit ? value.slice(0, limit) : value;
        }
        function summarizeInput(el) {
            return {
                type: el.type || '',
                name: el.name || '',
                id: el.id || '',
                autocomplete: el.autocomplete || ''
            };
        }
        function summarizeForm(el) {
            return {
                action: sanitizeURL(el.action || ''),
                method: (el.method || '').toLowerCase()
            };
        }
        function summarizeFrame(el) {
            return truncate(sanitizeURL(el.src || ''), 160);
        }
        var payload = {
            title: truncate(document.title || '', 160),
            readyState: document.readyState || '',
            url: sanitizeURL(window.location.href),
            online: navigator.onLine,
            bodyTextLength: (document.body && document.body.innerText ? document.body.innerText.length : 0),
            htmlLength: (document.documentElement && document.documentElement.outerHTML ? document.documentElement.outerHTML.length : 0),
            forms: Array.from(document.forms || []).slice(0, 6).map(summarizeForm),
            inputs: Array.from(document.querySelectorAll('input')).slice(0, 12).map(summarizeInput),
            iframes: Array.from(document.querySelectorAll('iframe')).slice(0, 6).map(summarizeFrame)
        };
        return JSON.stringify(payload);
    })();
    """
}

// MARK: - App Delegate

class AuthAppDelegate: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    var webView: WKWebView!
    var navigationHandler: AuthNavigationDelegate!
    var timeoutTimer: Timer?
    let req: AuthRequest
    let effectiveURL: String
    let samlFlow: SAMLFlowResult?
    private var loginAttempted = false
    private var usernameOnlyAttempted = false
    private var lastSubmittedOTPCode = ""
    private var lastUnknownSnapshot = ""
    private var repeatedUnknownSnapshotCount = 0
    private var manualOTPReadInProgress = false

    init(req: AuthRequest, url: String, samlFlow: SAMLFlowResult?) {
        self.req = req
        self.effectiveURL = url
        self.samlFlow = samlFlow
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .default()

        let dataStore = config.websiteDataStore
        dataStore.removeData(ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(),
                            modifiedSince: Date.distantPast) {
            printInfo("cleared WebView data store")
        }

        webView = WKWebView(frame: NSRect(x: 0, y: 0, width: 480, height: 640), configuration: config)
        if let customUA = req.webViewUserAgent, !customUA.isEmpty {
            webView.customUserAgent = customUA
            printInfo("applied custom WebView user-agent")
        }
        navigationHandler = AuthNavigationDelegate(req: req, samlFlow: samlFlow)
        webView.navigationDelegate = navigationHandler

        config.websiteDataStore.httpCookieStore.add(navigationHandler)

        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 480, height: 640),
            styleMask: [.titled, .closable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "VPN Authentication"
        window.contentView = webView
        window.center()

        if req.hasCredentials {
            printInfo("auto-login mode (credentials provided)")
        } else {
            printInfo("manual mode — please log in via the window")
        }
        window.makeKeyAndOrderFront(nil)

        guard let url = URL(string: effectiveURL) else {
            outputError("invalid URL: \(sanitizeLogURL(effectiveURL))", code: "AUTH_DRIVER_INVALID_REQUEST")
        }
        installPresetCookies(req.presetCookies, into: config.websiteDataStore.httpCookieStore) {
            self.webView.load(URLRequest(url: url))
        }

        if req.hasCredentials || req.manualOTPStdin {
            Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] timer in
                self?.checkPageAndAutoFill(timer: timer)
            }
        }

        timeoutTimer = Timer.scheduledTimer(withTimeInterval: req.timeout, repeats: false) { _ in
            outputError("authentication timed out after \(Int(self.req.timeout))s", code: "AUTH_DRIVER_TIMEOUT")
        }
    }

    private func checkPageAndAutoFill(timer: Timer) {
        webView.evaluateJavaScript(pageDetectionScript(selectors: req.selectors)) { [weak self] result, error in
            guard let self = self, let pageType = result as? String else {
                if let error = error { printError("page detect error: \(error)") }
                return
            }
            printInfo("page type: \(pageType)")

            switch pageType {
            case "login":
                self.lastUnknownSnapshot = ""
                self.repeatedUnknownSnapshotCount = 0
                if !self.loginAttempted, let username = self.req.username, let password = self.req.password {
                    self.loginAttempted = true
                    printInfo("detected login page — auto-filling credentials")
                    let script = loginFormScript(username: username, password: password, selectors: self.req.selectors)
                    self.webView.evaluateJavaScript(script) { _, err in
                        if let err = err { printError("login injection error: \(err)") }
                    }
                }

            case "username_only":
                self.lastUnknownSnapshot = ""
                self.repeatedUnknownSnapshotCount = 0
                if !self.usernameOnlyAttempted, let username = self.req.username {
                    self.usernameOnlyAttempted = true
                    printInfo("detected username-only page — auto-filling username")
                    let script = usernameOnlyFormScript(username: username, selectors: self.req.selectors)
                    self.webView.evaluateJavaScript(script) { _, err in
                        if let err = err { printError("username-only injection error: \(err)") }
                    }
                }

            case "otp":
                self.lastUnknownSnapshot = ""
                self.repeatedUnknownSnapshotCount = 0
                if let secret = self.req.totpSecret {
                    printInfo("detected OTP page — generating TOTP code")
                    guard let code = generateTOTP(secret: secret) else {
                        printError("TOTP generation failed — falling back to manual entry")
                        return
                    }
                    if code == self.lastSubmittedOTPCode {
                        return
                    }
                    self.lastSubmittedOTPCode = code
                    printInfo("generated TOTP code")
                    let script = otpFormScript(code: code, selectors: self.req.selectors)
                    self.webView.evaluateJavaScript(script) { _, err in
                        if let err = err { printError("OTP injection error: \(err)") }
                    }
                } else if self.req.manualOTPStdin {
                    self.requestManualOTP()
                }

            default:
                self.webView.evaluateJavaScript(unknownPageSnapshotScript()) { result, err in
                    if let err = err {
                        printError("unknown page snapshot error: \(err)")
                        return
                    }
                    guard let snapshot = result as? String else { return }
                    if snapshot != self.lastUnknownSnapshot {
                        self.lastUnknownSnapshot = snapshot
                        self.repeatedUnknownSnapshotCount = 1
                        printInfo("unknown page snapshot: \(snapshot)")
                    } else {
                        self.repeatedUnknownSnapshotCount += 1
                    }
                    if self.isBlankUnknownSnapshot(snapshot) {
                        if self.repeatedUnknownSnapshotCount == 10 {
                            printError("blank WebView page still present after \(self.repeatedUnknownSnapshotCount)s; check DNS/routing for the SAML IdP")
                        }
                        if self.repeatedUnknownSnapshotCount >= 30 {
                            outputError("blank WebView page persisted for \(self.repeatedUnknownSnapshotCount)s; check DNS/routing for the SAML IdP")
                        }
                    }
                }
            }
        }
    }

    private func requestManualOTP() {
        if manualOTPReadInProgress { return }
        manualOTPReadInProgress = true
        printInfo("detected OTP page — enter code in WebView window or terminal")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let rawCode: String?
            if self.req.protocolMode {
                // Stdin was consumed for the v1 JSON request; read from /dev/tty if available.
                if let tty = fopen("/dev/tty", "r") {
                    defer { fclose(tty) }
                    var buf = [CChar](repeating: 0, count: 128)
                    if fgets(&buf, Int32(buf.count), tty) != nil {
                        rawCode = String(cString: buf)
                    } else {
                        rawCode = nil
                    }
                } else {
                    rawCode = nil
                }
            } else {
                rawCode = readLine()
            }
            DispatchQueue.main.async {
                guard let code = rawCode?.trimmingCharacters(in: .whitespacesAndNewlines), !code.isEmpty else {
                    return
                }
                self.manualOTPReadInProgress = false
                self.lastSubmittedOTPCode = code
                printInfo("received manual OTP code")
                let script = otpFormScript(code: code, selectors: self.req.selectors)
                self.webView.evaluateJavaScript(script) { _, err in
                    if let err = err { printError("manual OTP injection error: \(err)") }
                }
            }
        }
    }

    private func isBlankUnknownSnapshot(_ snapshot: String) -> Bool {
        guard let data = snapshot.data(using: .utf8),
              let payload = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return false
        }
        let url = payload["url"] as? String ?? ""
        let bodyTextLength = payload["bodyTextLength"] as? Int ?? 0
        let htmlLength = payload["htmlLength"] as? Int ?? 0
        let forms = payload["forms"] as? [Any] ?? []
        let inputs = payload["inputs"] as? [Any] ?? []
        let iframes = payload["iframes"] as? [Any] ?? []
        return (url == "about:blank" || url == "nullblank") &&
            bodyTextLength == 0 &&
            htmlLength <= 80 &&
            forms.isEmpty &&
            inputs.isEmpty &&
            iframes.isEmpty
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return true
    }
}

// MARK: - Navigation Delegate

class AuthNavigationDelegate: NSObject, WKNavigationDelegate, WKHTTPCookieStoreObserver {
    private var completed = false
    let req: AuthRequest
    let samlFlow: SAMLFlowResult?

    init(req: AuthRequest, samlFlow: SAMLFlowResult?) {
        self.req = req
        self.samlFlow = samlFlow
        super.init()
    }

    func webView(_ webView: WKWebView,
                 decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = navigationAction.request.url else {
            decisionHandler(.allow)
            return
        }
        let urlString = url.absoluteString
        printInfo("navigation: \(sanitizeLogURL(urlString))")

        if urlString.hasPrefix("http://localhost:29786/") {
            let pathComponents = url.pathComponents
            if let token = pathComponents.last, token != "/" {
                completeAuth(cookie: token, cookieName: "localhost-callback", host: url.host ?? "", url: urlString)
                decisionHandler(.cancel)
                return
            }
        }

        if urlString.contains("saml_ac_login.html") || urlString.contains("+CSCOE+/saml") {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
                webView.configuration.websiteDataStore.httpCookieStore.getAllCookies { cookies in
                    for cookie in cookies {
                        if cookie.name == "acSamlv2Token" {
                            self.completeAuth(cookie: cookie.value, cookieName: cookie.name, host: cookie.domain, url: urlString, cookies: cookies)
                            return
                        }
                    }
                }
            }
        }

        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
        printInfo("navigation commit: \(sanitizedWebViewURL(webView))")
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        let title = String((webView.title ?? "").prefix(160))
        printInfo("navigation finish: url=\(sanitizedWebViewURL(webView)) title=\(title)")
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        printError("navigation failed: url=\(sanitizedWebViewURL(webView)) \(navigationFailureSummary(error))")
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        printError("navigation provisional failed: url=\(sanitizedWebViewURL(webView)) \(navigationFailureSummary(error))")
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        printError("web content process terminated: url=\(sanitizedWebViewURL(webView))")
    }

    func cookiesDidChange(in cookieStore: WKHTTPCookieStore) {
        guard !completed else { return }
        cookieStore.getAllCookies { cookies in
            for cookie in cookies {
                if cookie.name == "acSamlv2Token" || cookie.name == "webvpn" {
                    self.completeAuth(cookie: cookie.value, cookieName: cookie.name, host: cookie.domain, url: "", cookies: cookies)
                    return
                }
            }
        }
    }

    private func completeAuth(cookie: String, cookieName: String, host: String, url: String, cookies: [HTTPCookie] = []) {
        guard !completed else { return }
        completed = true
        let cookieSummary = cookies.map { "\($0.name) domain=\($0.domain) path=\($0.path)" }.joined(separator: " | ")
        if !cookieSummary.isEmpty {
            printInfo("cookie inventory: \(cookieSummary)")
        }
        printInfo("trigger cookie: \(cookieName)")

        let serializedCookies: [[String: String]] = cookies.map {
            [
                "name": $0.name,
                "value": $0.value,
                "domain": $0.domain,
                "path": $0.path,
            ]
        }

        if let flow = samlFlow {
            printInfo("got SAML token — completing gateway handshake...")
            if let session = completeSAMLAuth(
                serverHost: flow.serverHost,
                opaqueXML: flow.opaqueXML,
                samlToken: cookie,
                mimicry: req.mimicry
            ) {
                printInfo("got VPN session cookie!")
                if req.protocolMode {
                    outputJSON([
                        "protocol": authDriverProtocolV1,
                        "ok": true,
                        "kind": "openconnect_cookie",
                        "cookie": session.cookie,
                        "cookie_name": "webvpn",
                        "host": session.host,
                    ])
                } else {
                    outputJSON([
                        "cookie": session.cookie,
                        "host": session.host,
                        "timestamp": ISO8601DateFormatter().string(from: Date()),
                    ])
                }
            } else {
                if req.protocolMode {
                    outputError("gateway handshake failed after SSO", code: "AUTH_DRIVER_FAILED")
                }
                printError("gateway handshake failed — outputting raw SAML token")
                outputJSON([
                    "cookie": cookie,
                    "host": host,
                    "saml_token": true,
                    "timestamp": ISO8601DateFormatter().string(from: Date()),
                ])
            }
        } else {
            printInfo("auth complete! Got token cookie.")
            if req.protocolMode {
                outputJSON([
                    "protocol": authDriverProtocolV1,
                    "ok": true,
                    "kind": "sso_token",
                    "token": cookie,
                    "cookie_name": cookieName,
                    "host": host,
                    "cookies": serializedCookies,
                ])
            } else {
                outputJSON([
                    "cookie": cookie,
                    "cookie_name": cookieName,
                    "cookies": serializedCookies,
                    "host": host,
                    "url": url,
                    "timestamp": ISO8601DateFormatter().string(from: Date()),
                ])
            }
        }

        DispatchQueue.main.async {
            NSApplication.shared.terminate(nil)
        }
    }
}

// MARK: - Entry point

guard let req = parseRequest() else {
    exit(1)
}

if req.hasTOTP {
    let check = Process()
    check.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    check.arguments = ["which", "totp-cli"]
    check.standardOutput = FileHandle.nullDevice
    check.standardError = FileHandle.nullDevice
    try? check.run()
    check.waitUntilExit()
    if check.terminationStatus != 0 {
        outputError("totp-cli not found — install with: brew install totp-cli", code: "AUTH_DRIVER_FAILED")
    }
}

var samlFlow: SAMLFlowResult?
var effectiveURL: String

if let server = req.server {
    printInfo("full flow: fetching SAML config from \(sanitizeLogURL(server))...")
    guard let flow = fetchSAMLConfig(server: server, mimicry: req.mimicry) else {
        outputError("failed to get SAML config from gateway", code: "AUTH_DRIVER_FAILED")
    }
    samlFlow = flow
    effectiveURL = flow.samlURL
} else if let url = req.url {
    effectiveURL = url
} else {
    outputError("missing authentication URL", code: "AUTH_DRIVER_INVALID_REQUEST")
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)

let delegate = AuthAppDelegate(req: req, url: effectiveURL, samlFlow: samlFlow)
app.delegate = delegate
app.run()
