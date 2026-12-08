import Foundation

// MARK: - OpenConnect SAML SSO v2 Protocol

struct SAMLClientMimicry {
    let userAgent: String
    let version: String
    let deviceID: String
    let authMethods: [String]
    let httpHeaders: [String: String]

    static let defaultMimicry = SAMLClientMimicry(
        userAgent: "AnyConnect",
        version: "v9.12-unknown",
        deviceID: "mac-intel",
        authMethods: ["single-sign-on-v2"],
        httpHeaders: [:]
    )

    init(
        userAgent: String? = nil,
        version: String? = nil,
        os: String? = nil,
        deviceID: String? = nil,
        authMethods: [String]? = nil,
        httpHeaders: [String: String]? = nil
    ) {
        let ua = userAgent?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.userAgent = ua.isEmpty ? "AnyConnect" : ua
        let ver = version?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.version = ver.isEmpty ? "v9.12-unknown" : ver
        let dev = (deviceID?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 }
            ?? (os?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 }
            ?? "mac-intel"
        self.deviceID = dev
        let methods = (authMethods ?? []).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        self.authMethods = methods.isEmpty ? ["single-sign-on-v2"] : methods
        self.httpHeaders = httpHeaders ?? [:]
    }
}

struct SAMLFlowResult {
    let samlURL: String
    let opaqueXML: String
    let serverHost: String  // after redirects
}

private func xmlEscape(_ value: String) -> String {
    return value
        .replacingOccurrences(of: "&", with: "&amp;")
        .replacingOccurrences(of: "<", with: "&lt;")
        .replacingOccurrences(of: ">", with: "&gt;")
        .replacingOccurrences(of: "\"", with: "&quot;")
        .replacingOccurrences(of: "'", with: "&apos;")
}

private func normalizeServerTarget(_ raw: String) -> (url: String, hostPath: String) {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.hasPrefix("https://") || trimmed.hasPrefix("http://") {
        let stripped = trimmed
            .replacingOccurrences(of: "https://", with: "")
            .replacingOccurrences(of: "http://", with: "")
        return (trimmed, stripped)
    }
    return ("https://\(trimmed)", trimmed)
}

private func extraHeaderCurlArgs(_ headers: [String: String]) -> [String] {
    var args: [String] = []
    for (name, value) in headers.sorted(by: { $0.key < $1.key }) {
        let k = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let v = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !k.isEmpty, !v.isEmpty,
              !k.contains("\r"), !k.contains("\n"),
              !v.contains("\r"), !v.contains("\n") else { continue }
        args.append(contentsOf: ["-H", "\(k): \(v)"])
    }
    return args
}

/// Step 1: POST to gateway -> get SAML login URL + opaque data.
func fetchSAMLConfig(server: String, mimicry: SAMLClientMimicry = .defaultMimicry) -> SAMLFlowResult? {
    let normalized = normalizeServerTarget(server)
    let methodsXML = mimicry.authMethods
        .map { "<auth-method>\(xmlEscape($0))</auth-method>" }
        .joined()
    let initXML = """
    <?xml version="1.0" encoding="UTF-8"?>
    <config-auth client="vpn" type="init" aggregate-auth-version="2">\
    <version who="vpn">\(xmlEscape(mimicry.version))</version>\
    <device-id>\(xmlEscape(mimicry.deviceID))</device-id>\
    <capabilities>\(methodsXML)</capabilities>\
    <group-access>\(xmlEscape(normalized.url))</group-access>\
    </config-auth>
    """

    var targetURL = normalized.url
    var finalHost = normalized.hostPath
    let customHeaders = extraHeaderCurlArgs(mimicry.httpHeaders)

    // Step 1a: POST without following redirects to capture Location header.
    let headProcess = Process()
    headProcess.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
    var headArgs = [
        "-s", "-D", "-",
        "-o", "/dev/null",
        "-X", "POST",
        "-H", "User-Agent: \(mimicry.userAgent)",
        "-H", "Content-Type: application/xml; charset=utf-8",
        "-H", "X-Aggregate-Auth: 1",
    ]
    headArgs.append(contentsOf: customHeaders)
    headArgs.append(contentsOf: ["-d", initXML, targetURL])
    headProcess.arguments = headArgs

    let headPipe = Pipe()
    headProcess.standardOutput = headPipe
    headProcess.standardError = FileHandle.nullDevice

    do {
        try headProcess.run()
        headProcess.waitUntilExit()
    } catch {
        printError("curl redirect check failed: \(error)")
        return nil
    }

    let headData = headPipe.fileHandleForReading.readDataToEndOfFile()
    let headers = String(data: headData, encoding: .utf8) ?? ""

    for line in headers.components(separatedBy: "\n") {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasPrefix("location:") {
            let loc = trimmed.dropFirst("location:".count).trimmingCharacters(in: .whitespaces)
            targetURL = loc
            if let url = URL(string: loc), let host = url.host {
                let path = url.path.isEmpty ? "" : url.path
                finalHost = host + path
            }
            printInfo("gateway redirected to: \(sanitizeLogURL(targetURL))")
        }
    }

    // Step 1b: POST to the final URL (after redirect).
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
    var postArgs = [
        "-s",
        "-X", "POST",
        "-H", "User-Agent: \(mimicry.userAgent)",
        "-H", "Content-Type: application/xml; charset=utf-8",
        "-H", "X-Aggregate-Auth: 1",
        "-H", "X-Transcend-Version: 1",
    ]
    postArgs.append(contentsOf: customHeaders)
    postArgs.append(contentsOf: ["-d", initXML, targetURL])
    process.arguments = postArgs

    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = FileHandle.nullDevice

    do {
        try process.run()
        process.waitUntilExit()
    } catch {
        printError("curl failed: \(error)")
        return nil
    }

    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    let response = String(data: data, encoding: .utf8) ?? ""

    guard let samlURLMatch = response.range(of: "<sso-v2-login>", options: .literal),
          let samlURLEnd = response.range(of: "</sso-v2-login>", options: .literal) else {
        printError("no sso-v2-login found in gateway response")
        return nil
    }
    let samlURL = String(response[samlURLMatch.upperBound..<samlURLEnd.lowerBound])
        .replacingOccurrences(of: "&#x26;", with: "&")
        .replacingOccurrences(of: "&amp;", with: "&")

    guard let opaqueStart = response.range(of: "<opaque", options: .literal),
          let opaqueEnd = response.range(of: "</opaque>", options: .literal) else {
        printError("no opaque block found in gateway response")
        return nil
    }
    let opaqueXML = String(response[opaqueStart.lowerBound..<opaqueEnd.upperBound])

    if !finalHost.contains("/"),
       let hostStart = response.range(of: "<host-name>"),
       let hostEnd = response.range(of: "</host-name>") {
        finalHost = String(response[hostStart.upperBound..<hostEnd.lowerBound])
    }

    printInfo("SAML URL: \(sanitizeLogURL(samlURL))")
    printInfo("gateway host: \(finalHost)")

    return SAMLFlowResult(samlURL: samlURL, opaqueXML: opaqueXML, serverHost: finalHost)
}

/// Step 3: POST SAML token back to gateway -> get session cookie.
func completeSAMLAuth(
    serverHost: String,
    opaqueXML: String,
    samlToken: String,
    mimicry: SAMLClientMimicry = .defaultMimicry
) -> (cookie: String, host: String)? {
    let replyXML = """
    <?xml version="1.0" encoding="UTF-8"?>
    <config-auth client="vpn" type="auth-reply" aggregate-auth-version="2">\
    <version who="vpn">\(xmlEscape(mimicry.version))</version>\
    <device-id>\(xmlEscape(mimicry.deviceID))</device-id>\
    <session-token/><session-id/>\
    \(opaqueXML)\
    <auth><sso-token>\(xmlEscape(samlToken))</sso-token></auth>\
    </config-auth>
    """

    let baseHost = serverHost.components(separatedBy: "/").first ?? serverHost
    let path = serverHost.contains("/") ? "/" + serverHost.components(separatedBy: "/").dropFirst().joined(separator: "/") : ""

    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
    var args = [
        "-s",
        "-X", "POST",
        "-H", "User-Agent: \(mimicry.userAgent)",
        "-H", "Content-Type: application/xml; charset=utf-8",
        "-H", "X-Aggregate-Auth: 1",
        "-H", "X-Transcend-Version: 1",
        "-H", "Cookie: acSamlv2Token=\(samlToken)",
    ]
    args.append(contentsOf: extraHeaderCurlArgs(mimicry.httpHeaders))
    args.append(contentsOf: ["-d", replyXML, "https://\(baseHost)\(path)"])
    process.arguments = args

    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = FileHandle.nullDevice

    do {
        try process.run()
        process.waitUntilExit()
    } catch {
        printError("curl auth-reply failed: \(error)")
        return nil
    }

    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    let response = String(data: data, encoding: .utf8) ?? ""

    if let tokenStart = response.range(of: "<session-token>"),
       let tokenEnd = response.range(of: "</session-token>") {
        let sessionToken = String(response[tokenStart.upperBound..<tokenEnd.lowerBound])
        if !sessionToken.isEmpty {
            printInfo("got session token from gateway")
            return (cookie: sessionToken, host: baseHost)
        }
    }

    if response.contains("webvpn") && response.contains("session-token") {
        printError("gateway response has session info but could not be parsed")
    }

    printError("gateway auth-reply failed")
    return nil
}
