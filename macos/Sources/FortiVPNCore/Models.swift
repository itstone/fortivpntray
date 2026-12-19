import Foundation

public enum AppIdentity {
    public static let displayName = "fortivpntray"
    public static let author = "itstone"
    public static let authorURL = URL(string: "https://github.com/itstone")!
    public static let identifier = "com.itstone.fortivpntray"
    public static let helperLabel = "com.itstone.fortivpntray.helper"
    public static let helperVersion = "0.2.0"
    public static let socketPath = "/var/run/fortivpntray-helper.sock"
}

public struct VPNError: LocalizedError, Equatable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }
}

public enum AuthType: String, Codable, CaseIterable, Identifiable {
    case password = "Password", saml = "Saml"
    public var id: String { rawValue }
    public var title: String { self == .password ? "Password" : "SAML / SSO" }
}

public struct VPNProfile: Codable, Identifiable, Equatable {
    public var id = UUID().uuidString
    public var name = ""
    public var host = ""
    public var port = 8443
    public var authType: AuthType = .password
    public var username: String? = nil
    public var realm: String? = nil
    public var trustedCerts: [String] = []
    public var ignoreCertErrors = false
    public var extraArgs: [String] = []
    public init() {}
    enum CodingKeys: String, CodingKey {
        case id, name, host, port, username, realm
        case authType = "auth_type", trustedCerts = "trusted_certs"
        case ignoreCertErrors = "ignore_cert_errors", extraArgs = "extra_args"
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        host = try c.decode(String.self, forKey: .host)
        port = try c.decode(Int.self, forKey: .port)
        authType = try c.decode(AuthType.self, forKey: .authType)
        username = try c.decodeIfPresent(String.self, forKey: .username)
        realm = try c.decodeIfPresent(String.self, forKey: .realm)
        trustedCerts = try c.decodeIfPresent([String].self, forKey: .trustedCerts) ?? []
        ignoreCertErrors = try c.decodeIfPresent(Bool.self, forKey: .ignoreCertErrors) ?? false
        extraArgs = try c.decodeIfPresent([String].self, forKey: .extraArgs) ?? []
    }
    public func validated() throws -> VPNProfile {
        var result = self
        result.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        result.host = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if let rawRealm = realm {
            let trimmedRealm = rawRealm.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedRealm.isEmpty {
                result.realm = nil
            } else {
                guard !trimmedRealm.contains(where: { $0.isWhitespace || $0 == "\0" }) else {
                    throw VPNError("Realm must not contain spaces or line breaks.")
                }
                result.realm = trimmedRealm
            }
        }
        result.trustedCerts = trustedCerts.map(Validation.normalizedDigest)
        guard !result.name.isEmpty, Validation.hostname(result.host), (1...65535).contains(port) else {
            throw VPNError("Enter a name, a hostname or IPv4 address, and a port between 1 and 65535.")
        }
        guard !id.isEmpty, result.trustedCerts.allSatisfy(Validation.digest) else {
            throw VPNError("Each trusted certificate must be a 64-character SHA256 fingerprint.")
        }
        try Validation.extraArguments(result.extraArgs)
        return result
    }
    /// Builds safe CLI arguments for openfortivpn. Passwords are validated here for
    /// password profiles, but are never placed in CLI arguments — they are piped to
    /// openfortivpn stdin by the privileged helper.
    public func arguments(password: String?) throws -> [String] {
        let p = try validated()
        var args = ["\(p.host):\(p.port)"]
        if p.authType == .password {
            guard let user = p.username?.trimmingCharacters(in: .whitespacesAndNewlines), !user.isEmpty else {
                throw VPNError("Enter a username in the profile.")
            }
            guard let password, !password.isEmpty else { throw VPNError("Save a password in the profile before connecting.") }
            guard !password.contains("\n"), !password.contains("\r"), !password.contains("\0") else {
                throw VPNError("Enter a password without line breaks.")
            }
            args += ["-u", user]
        } else { args += ["--saml-login"] }
        args += p.trustedCerts.map { "--trusted-cert=\($0)" }
        if let realm = p.realm, !realm.isEmpty { args += ["--realm=\(realm)"] }
        args += ["--set-dns=0", "--pppd-use-peerdns=0", "-v"]
        return args + p.extraArgs
    }
}

public enum Validation {
    public static func hostname(_ text: String) -> Bool {
        !text.isEmpty && text.count <= 253 && text.first != "-" && text.first != "." &&
        text.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 46 }
    }
    public static func ipv4(_ text: String) -> Bool {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { !$0.isEmpty && $0.allSatisfy(\.isNumber) && UInt8($0) != nil }
    }
    public static func normalizedDigest(_ text: String) -> String {
        text.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: ":", with: "").lowercased()
    }
    public static func digest(_ text: String) -> Bool {
        text.count == 64 && text.utf8.allSatisfy { (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }
    }
    private static func isValidInterfaceName(_ text: String) -> Bool {
        !text.isEmpty && text.count <= 32 && text.utf8.allSatisfy {
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 95
        }
    }
    private static func isValidCipherList(_ text: String) -> Bool {
        let allowedPunctuation = Set(":!@+-_.")
        return !text.isEmpty && text.count <= 512 && text.allSatisfy {
            ($0.isASCII && ($0.isLetter || $0.isNumber)) || allowedPunctuation.contains($0)
        }
    }
    public static func extraArguments(_ args: [String]) throws {
        // Strict allowlist matching the privileged helper: keeps credentials,
        // configuration, DNS, plugins and external programs under app control.
        let exactAllowed: Set<String> = [
            "-v", "-vv", "-vvv", "-q",
            "--set-routes=0", "--set-routes=1", "--no-routes",
            "--half-internet-routes=0", "--half-internet-routes=1",
            "--seclevel-1", "--insecure-ssl", "--no-ftm-push",
            "--use-syslog", "--pppd-use-syslog=0", "--pppd-use-syslog=1",
            "--pppd-accept-remote=0", "--pppd-accept-remote=1",
        ]
        for arg in args {
            guard !arg.isEmpty, !arg.contains("\n"), !arg.contains("\r"), !arg.contains("\0") else {
                throw VPNError("This extra argument is managed by the app or unsupported: \(arg)")
            }
            if exactAllowed.contains(arg) { continue }
            let valid: Bool
            if arg.hasPrefix("--persistent=") {
                valid = UInt32(arg.dropFirst("--persistent=".count)) != nil
            } else if arg.hasPrefix("--ifname=") {
                valid = isValidInterfaceName(String(arg.dropFirst("--ifname=".count)))
            } else if arg.hasPrefix("--sni=") {
                valid = hostname(String(arg.dropFirst("--sni=".count)))
            } else if arg.hasPrefix("--min-tls=") {
                let version = String(arg.dropFirst("--min-tls=".count))
                valid = ["1.0", "1.1", "1.2", "1.3"].contains(version)
            } else if arg.hasPrefix("--cipher-list=") {
                valid = isValidCipherList(String(arg.dropFirst("--cipher-list=".count)))
            } else if arg.hasPrefix("--otp=") {
                let value = String(arg.dropFirst("--otp=".count))
                valid = !value.isEmpty && !value.contains(where: \.isWhitespace)
            } else if arg.hasPrefix("--otp-delay=") {
                valid = UInt32(arg.dropFirst("--otp-delay=".count)) != nil
            } else if arg.hasPrefix("--otp-prompt=") {
                valid = !arg.dropFirst("--otp-prompt=".count).isEmpty
            } else {
                valid = false
            }
            if !valid {
                throw VPNError("This extra argument is managed by the app or unsupported: \(arg)")
            }
        }
    }
}

public enum AppTheme: String, Codable, CaseIterable, Identifiable {
    case system, dark, light
    public var id: String { rawValue }
}

public struct AppSettings: Codable, Equatable {
    public var debugMode = false
    public var helperDeclined = false
    public var dnsFallback = true
    public var language: AppLanguage = .english
    public var theme: AppTheme = .dark
    public var startInMenuBar = false
    public var lastProfileID: String? = nil
    public init() {}
    enum CodingKeys: String, CodingKey {
        case debugMode = "debug_mode", helperDeclined = "helper_declined", dnsFallback = "dns_fallback"
        case language, theme
        case startInMenuBar = "start_in_menu_bar", lastProfileID = "last_profile_id"
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        debugMode = try c.decodeIfPresent(Bool.self, forKey: .debugMode) ?? false
        helperDeclined = try c.decodeIfPresent(Bool.self, forKey: .helperDeclined) ?? false
        dnsFallback = try c.decodeIfPresent(Bool.self, forKey: .dnsFallback) ?? true
        language = try c.decodeIfPresent(AppLanguage.self, forKey: .language) ?? .english
        theme = try c.decodeIfPresent(AppTheme.self, forKey: .theme) ?? .dark
        startInMenuBar = try c.decodeIfPresent(Bool.self, forKey: .startInMenuBar) ?? false
        lastProfileID = try c.decodeIfPresent(String.self, forKey: .lastProfileID)
    }
}
